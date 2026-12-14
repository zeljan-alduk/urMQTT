//! `urmqtt-control`: builds, signs and publishes control messages
//! (docs/SECURITY.md "Control channel", docs/PROVISIONING.md).
//!
//! ```text
//! urmqtt-control revoke   --cert device.pem | --serial HEX  [...]
//! urmqtt-control unrevoke --cert device.pem | --serial HEX  [...]
//! urmqtt-control allow    --id device-001 [...]
//! urmqtt-control disallow --id device-001 [...]
//! urmqtt-control set-account --id sensor-9 --password-stdin [--class full|read-only|write-only]
//!                            [--iterations N]      add a password account, or change one
//! urmqtt-control set-account --id sensor-9 --hash 'pbkdf2-sha256$...'   (a hash made by
//!                            `urmqtt-config hash-password`; the broker never sees a password)
//! urmqtt-control remove-account --id sensor-9 [--id ...]
//! urmqtt-control boot-confirm  --disk-guid GUID [...]   confirm the boot slot on trial (ADR-298)
//! urmqtt-control boot-rollback --disk-guid GUID [...]   go back to the previous boot slot and reset
//!                                (GUID: the boot disk's GPT disk GUID, as the broker's boot log and
//!                                `urmqtt-disk slots status` print it)
//!
//! signing (one of):
//!   --key control.key          Ed25519 PKCS#8 PEM (dev; keep prod keys offline)
//!   --sign-cmd 'CMD'           the signing input on stdin, the 64-byte
//!                              signature (raw or hex) on stdout: an HSM via
//!                              pkcs11-tool, a cloud KMS CLI, ...
//! message:
//!   --env NAME                 deployment the message is for (required)
//!   --seq N                    sequence number (default: Unix time in ms)
//!   --not-before UNIX          start of validity (default: now - 60 s)
//!   --valid-for S              window length (default: 300 s)
//!   --out FILE                 also write the signed message to FILE
//! publishing (as a control service identity, over mTLS):
//!   --host H --port P          default 127.0.0.1:8883
//!   --ca ca.pem --client-cert operator.pem --client-key operator.key
//!   --client-id ID             default: the certificate's CN
//!   --no-publish               only build and sign (with --out)
//!
//! urmqtt-control publish-file FILE [publishing options]   send a stored message as is
//! urmqtt-control show FILE --pub control.pub --env NAME     verify and print a message
//! ```
//!
//! A PUBACK means the broker received the message, not that it was
//! applied: the broker acknowledges and then authenticates. The outcome is
//! in the broker's log (`control: seq N … applied` or `rejected: reason`)
//! and its statsd counters.
//!
//! `set-account` hashes the password (read from standard input, one line) here, with a random salt
//! from the operating system, PBKDF2-HMAC-SHA-256, 100 000 iterations unless `--iterations` says
//! fewer (the broker refuses more). Only the hash is signed and sent, and nothing prints a
//! password or a hash. The image must have `limits.max_runtime_accounts` > 0 and a listener in
//! password mode (`plaintext.auth` or `websocket.auth` = "password").

// RUSTSEC-2026-0620 (ADR-396): on x86_64, curve25519-dalek 4 is built with its serial backend, set in
// .cargo/config.toml. RUSTFLAGS in the environment replaces that file's flags, and cargo run from a
// directory outside the checkout does not read it; refuse to build then, instead of shipping a tool
// that may pick the AVX-512 IFMA backend on the operator's CPU.
#[cfg(all(target_arch = "x86_64", not(curve25519_dalek_backend = "serial")))]
compile_error!(
    "RUSTSEC-2026-0620: on x86_64 build with --cfg curve25519_dalek_backend=\"serial\" \
     (.cargo/config.toml sets it; RUSTFLAGS in the environment replaces it, so add the flag there too)"
);

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Command as Proc, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signer, SigningKey};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use urmqtt_control::{AccountClass, Command, Message};

#[derive(Default)]
struct Opts {
    serials: Vec<Vec<u8>>,
    disk_guids: Vec<Vec<u8>>,
    ids: Vec<String>,
    key: Option<String>,
    sign_cmd: Option<String>,
    env: Option<String>,
    seq: Option<u64>,
    not_before: Option<u64>,
    valid_for: u64,
    out: Option<String>,
    host: String,
    port: u16,
    ca: Option<String>,
    client_cert: Option<String>,
    client_key: Option<String>,
    client_id: Option<String>,
    no_publish: bool,
    public_key: Option<String>,
    class: Option<String>,
    hash: Option<String>,
    password_stdin: bool,
    iterations: Option<u32>,
}

fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

fn hex(s: &str) -> Result<Vec<u8>, String> {
    let s: String = s.chars().filter(|c| *c != ':').collect();
    if s.len() % 2 != 0 || s.is_empty() {
        return Err(format!("{s:?}: not a hex serial"));
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|e| format!("{s:?}: {e}")))
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}

/// A GUID in its printed (RFC 4122) form, as the 16 bytes GPT stores: the
/// first three fields little-endian.
fn disk_guid(s: &str) -> Result<Vec<u8>, String> {
    let bad = || format!("{s:?}: not a GUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)");
    let groups: Vec<&str> = s.split('-').collect();
    if groups.iter().map(|g| g.len()).collect::<Vec<_>>() != [8, 4, 4, 4, 12] {
        return Err(bad());
    }
    let b = hex(&groups.concat()).map_err(|_| bad())?;
    let mut g = vec![b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6]];
    g.extend_from_slice(&b[8..]);
    Ok(g)
}

/// The printed form of a GUID stored as GPT does.
fn guid_text(g: &[u8]) -> String {
    if g.len() != 16 {
        return to_hex(g);
    }
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{}-{}",
        g[3],
        g[2],
        g[1],
        g[0],
        g[5],
        g[4],
        g[7],
        g[6],
        to_hex(&g[8..10]),
        to_hex(&g[10..])
    )
}

/// An item as the operator wrote it.
fn item_text(command: Command, i: &[u8]) -> String {
    if command.on_serials() {
        to_hex(i)
    } else if command.on_boot() {
        guid_text(i)
    } else {
        String::from_utf8_lossy(i).into_owned()
    }
}

/// The serial number of the (first) certificate in a PEM file.
fn serial_of(path: &str) -> Result<Vec<u8>, String> {
    let certs =
        x509_cert::Certificate::load_pem_chain(&read(path)?).map_err(|e| format!("{path}: {e}"))?;
    let c = certs
        .first()
        .ok_or_else(|| format!("{path}: no certificate"))?;
    Ok(c.tbs_certificate().serial_number().as_bytes().to_vec())
}

fn common_name(path: &str) -> Result<String, String> {
    let certs =
        x509_cert::Certificate::load_pem_chain(&read(path)?).map_err(|e| format!("{path}: {e}"))?;
    let c = certs
        .first()
        .ok_or_else(|| format!("{path}: no certificate"))?;
    let subject = c.tbs_certificate().subject().to_string();
    subject
        .split(',')
        .find_map(|p| p.trim().strip_prefix("CN="))
        .map(String::from)
        .ok_or_else(|| format!("{path}: no CN; pass --client-id"))
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        valid_for: 300,
        host: "127.0.0.1".into(),
        port: 8883,
        ..Opts::default()
    };
    let mut it = args.iter();
    while let Some(k) = it.next() {
        let mut v = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{k} needs a value"))
        };
        match k.as_str() {
            "--serial" => o.serials.push(hex(&v()?)?),
            "--cert" => o.serials.push(serial_of(&v()?)?),
            "--id" => o.ids.push(v()?),
            "--disk-guid" => o.disk_guids.push(disk_guid(&v()?)?),
            "--key" => o.key = Some(v()?),
            "--sign-cmd" => o.sign_cmd = Some(v()?),
            "--env" => o.env = Some(v()?),
            "--seq" => o.seq = Some(v()?.parse().map_err(|e| format!("--seq: {e}"))?),
            "--not-before" => {
                o.not_before = Some(v()?.parse().map_err(|e| format!("--not-before: {e}"))?)
            }
            "--valid-for" => o.valid_for = v()?.parse().map_err(|e| format!("--valid-for: {e}"))?,
            "--out" => o.out = Some(v()?),
            "--host" => o.host = v()?,
            "--port" => o.port = v()?.parse().map_err(|e| format!("--port: {e}"))?,
            "--ca" => o.ca = Some(v()?),
            "--client-cert" => o.client_cert = Some(v()?),
            "--client-key" => o.client_key = Some(v()?),
            "--client-id" => o.client_id = Some(v()?),
            "--no-publish" => o.no_publish = true,
            "--pub" => o.public_key = Some(v()?),
            "--class" => o.class = Some(v()?),
            "--hash" => o.hash = Some(v()?),
            "--password-stdin" => o.password_stdin = true,
            "--iterations" => {
                o.iterations = Some(v()?.parse().map_err(|e| format!("--iterations: {e}"))?)
            }
            _ => return Err(format!("unknown option {k}")),
        }
    }
    Ok(o)
}

/// The Ed25519 signature over `input`, from the key file or the command.
fn sign(o: &Opts, input: &[u8]) -> Result<[u8; 64], String> {
    match (&o.key, &o.sign_cmd) {
        (Some(path), None) => {
            let seed = urmqtt_control::parse_private_key(&read(path)?)
                .ok_or_else(|| format!("{path}: not an Ed25519 PKCS#8 key (BEGIN PRIVATE KEY)"))?;
            Ok(SigningKey::from_bytes(&seed).sign(input).to_bytes())
        }
        (None, Some(cmd)) => {
            let mut child = Proc::new("/bin/sh")
                .args(["-c", cmd])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .map_err(|e| format!("--sign-cmd: {e}"))?;
            child
                .stdin
                .take()
                .ok_or("--sign-cmd: no stdin")?
                .write_all(input)
                .map_err(|e| format!("--sign-cmd: {e}"))?;
            let out = child
                .wait_with_output()
                .map_err(|e| format!("--sign-cmd: {e}"))?;
            if !out.status.success() {
                return Err(format!("--sign-cmd failed: {}", out.status));
            }
            let raw = if out.stdout.len() == 64 {
                out.stdout
            } else {
                hex(String::from_utf8_lossy(&out.stdout).trim())?
            };
            raw.try_into()
                .map_err(|_| "--sign-cmd must print a 64-byte Ed25519 signature".into())
        }
        _ => Err("give exactly one of --key or --sign-cmd".into()),
    }
}

/// The one `set-account` item: the id, the class and the hash, made here
/// from the password on standard input or taken from `--hash`.
fn account_item(o: &Opts) -> Result<Vec<u8>, String> {
    if !o.serials.is_empty() || o.ids.len() != 1 {
        return Err("set-account takes exactly one --id (and no --cert or --serial)".into());
    }
    let class = match o.class.as_deref() {
        None => AccountClass::Full,
        Some(c) => AccountClass::from_name(c)
            .ok_or_else(|| format!("--class {c:?}: use full, read-only or write-only"))?,
    };
    let hash = match (&o.hash, o.password_stdin) {
        (Some(h), false) => h.clone(),
        (None, true) => {
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .map_err(|e| format!("stdin: {e}"))?;
            let pw = line.trim_end_matches(['\n', '\r']);
            if pw.is_empty() {
                return Err("the password on standard input is empty".into());
            }
            if pw.len() > urmqtt_cfg::passwd::MAX_PASSWORD {
                return Err(format!(
                    "a password is at most {} bytes",
                    urmqtt_cfg::passwd::MAX_PASSWORD
                ));
            }
            let iterations = o
                .iterations
                .unwrap_or(urmqtt_cfg::passwd::DEFAULT_ITERATIONS);
            let mut salt = [0u8; 16];
            std::fs::File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut salt))
                .map_err(|e| format!("/dev/urandom: {e}"))?;
            urmqtt_cfg::passwd::encode(pw.as_bytes(), &salt, iterations)
                .map_err(|e| format!("password hash: {}", e.msg()))?
        }
        _ => return Err("set-account needs exactly one of --password-stdin and --hash".into()),
    };
    urmqtt_control::encode_account(class, &o.ids[0], &hash).ok_or_else(|| {
        format!(
            "invalid account: the id uses A-Z a-z 0-9 - _ . : (at most 64), the hash must be pbkdf2-sha256 with at most {} iterations",
            urmqtt_control::MAX_ACCOUNT_ITERATIONS
        )
    })
}

/// What a message names, for the tool's own output: serials in hex, ids as
/// text, and for an account item the id and class (never the hash).
fn describe(command: Command, item: &[u8]) -> String {
    if command == Command::SetAccount {
        return match urmqtt_control::parse_account(item) {
            Ok(a) => format!("{} ({})", a.id, a.class.name()),
            Err(_) => "?".into(),
        };
    }
    item_text(command, item)
}

fn build(command: Command, o: &Opts) -> Result<Vec<u8>, String> {
    let env = o.env.as_deref().ok_or("--env is required")?;
    let items: Vec<Vec<u8>> = if command.on_boot() {
        if !o.ids.is_empty() || !o.serials.is_empty() || o.disk_guids.len() != 1 {
            return Err(format!(
                "{} takes exactly one --disk-guid, nothing else",
                command.name()
            ));
        }
        o.disk_guids.clone()
    } else if !o.disk_guids.is_empty() {
        return Err(format!("{} does not take --disk-guid", command.name()));
    } else if command == Command::SetAccount {
        vec![account_item(o)?]
    } else if command.on_serials() {
        if !o.ids.is_empty() {
            return Err(format!(
                "{} takes --cert or --serial, not --id",
                command.name()
            ));
        }
        o.serials.clone()
    } else {
        if !o.serials.is_empty() {
            return Err(format!(
                "{} takes --id, not --cert or --serial",
                command.name()
            ));
        }
        o.ids.iter().map(|s| s.as_bytes().to_vec()).collect()
    };
    if command != Command::SetAccount && (o.hash.is_some() || o.password_stdin || o.class.is_some())
    {
        return Err(format!(
            "{} takes no --hash, --password-stdin or --class",
            command.name()
        ));
    }
    let t = now();
    let not_before = o.not_before.unwrap_or(t.as_secs().saturating_sub(60));
    let m = Message {
        seq: o.seq.unwrap_or(t.as_millis() as u64),
        not_before,
        not_after: not_before + o.valid_for,
        command,
        items,
    };
    let body = urmqtt_control::encode_body(&m).ok_or(
        "invalid message: 1..=64 unique items (accounts: 1..=8); serials 1..=20 bytes; ids without / + # NUL or a leading $; account ids A-Z a-z 0-9 - _ . :; one disk GUID for a boot command",
    )?;
    let sig = sign(o, &urmqtt_control::signing_input(env, &body))?;
    let mut wire = body;
    wire.extend_from_slice(&sig);
    eprintln!(
        "urmqtt-control: {} seq {} for env {env}, valid {}..{} ({} item(s): {}), {} bytes",
        command.name(),
        m.seq,
        m.not_before,
        m.not_after,
        m.items.len(),
        m.items
            .iter()
            .map(|i| describe(command, i))
            .collect::<Vec<_>>()
            .join(" "),
        wire.len()
    );
    Ok(wire)
}

// --- MQTT over TLS, just enough to publish one QoS 1 message --------------

fn remaining_len(mut n: usize, out: &mut Vec<u8>) {
    loop {
        let mut b = (n % 128) as u8;
        n /= 128;
        if n > 0 {
            b |= 0x80;
        }
        out.push(b);
        if n == 0 {
            break;
        }
    }
}

fn packet(header: u8, body: &[u8]) -> Vec<u8> {
    let mut p = vec![header];
    remaining_len(body.len(), &mut p);
    p.extend_from_slice(body);
    p
}

fn read_packet(s: &mut impl Read) -> Result<(u8, Vec<u8>), String> {
    let mut h = [0u8; 1];
    s.read_exact(&mut h).map_err(|e| format!("read: {e}"))?;
    let (mut len, mut mult) = (0usize, 1usize);
    loop {
        let mut b = [0u8; 1];
        s.read_exact(&mut b).map_err(|e| format!("read: {e}"))?;
        len += usize::from(b[0] & 0x7f) * mult;
        if b[0] & 0x80 == 0 {
            break;
        }
        mult *= 128;
        if mult > 128 * 128 * 128 {
            return Err("bad remaining length".into());
        }
    }
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).map_err(|e| format!("read: {e}"))?;
    Ok((h[0], body))
}

fn publish(o: &Opts, payload: &[u8]) -> Result<(), String> {
    let (ca, cert, key) = match (&o.ca, &o.client_cert, &o.client_key) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        _ => return Err("publishing needs --ca, --client-cert and --client-key".into()),
    };
    let id = match &o.client_id {
        Some(i) => i.clone(),
        None => common_name(cert)?,
    };
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&read(ca)?) {
        roots
            .add(c.map_err(|e| format!("{ca}: {e}"))?)
            .map_err(|e| format!("{ca}: {e}"))?;
    }
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&read(cert)?)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{cert}: {e}"))?;
    let key = PrivateKeyDer::from_pem_slice(&read(key)?).map_err(|e| format!("{key}: {e}"))?;
    let cfg = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
        .map_err(|e| e.to_string())?;
    let name = ServerName::try_from(o.host.clone()).map_err(|e| e.to_string())?;
    let tls = ClientConnection::new(Arc::new(cfg), name).map_err(|e| e.to_string())?;
    let tcp = TcpStream::connect((o.host.as_str(), o.port)).map_err(|e| format!("connect: {e}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    let mut s = StreamOwned::new(tls, tcp);

    // CONNECT: MQTT 3.1.1, clean session, keepalive 30 s.
    let mut body = vec![0, 4, b'M', b'Q', b'T', b'T', 4, 0x02, 0, 30];
    body.extend_from_slice(&(id.len() as u16).to_be_bytes());
    body.extend_from_slice(id.as_bytes());
    s.write_all(&packet(0x10, &body))
        .map_err(|e| format!("CONNECT: {e}"))?;
    match read_packet(&mut s)? {
        (0x20, b) if b.get(1) == Some(&0) => {}
        (0x20, b) => return Err(format!("CONNACK refused (code {:?})", b.get(1))),
        (h, _) => return Err(format!("expected CONNACK, got packet type {:#x}", h >> 4)),
    }
    // PUBLISH QoS 1, packet id 1.
    let topic = urmqtt_control::TOPIC;
    let mut body = Vec::with_capacity(4 + topic.len() + payload.len());
    body.extend_from_slice(&(topic.len() as u16).to_be_bytes());
    body.extend_from_slice(topic.as_bytes());
    body.extend_from_slice(&1u16.to_be_bytes());
    body.extend_from_slice(payload);
    s.write_all(&packet(0x32, &body))
        .map_err(|e| format!("PUBLISH: {e}"))?;
    match read_packet(&mut s)? {
        (0x40, b) if b == [0, 1] => {}
        (h, _) => return Err(format!("expected PUBACK, got packet type {:#x}", h >> 4)),
    }
    let _ = s.write_all(&[0xe0, 0]);
    let _ = s.flush();
    eprintln!(
        "urmqtt-control: delivered to {}:{} as {id} (PUBACK); the broker's log shows whether it was applied",
        o.host, o.port
    );
    Ok(())
}

fn show(path: &str, o: &Opts) -> Result<(), String> {
    let env = o.env.as_deref().ok_or("--env is required")?;
    let pubkey = o
        .public_key
        .as_deref()
        .ok_or("--pub control.pub is required")?;
    let key = urmqtt_control::parse_public_key(&read(pubkey)?)
        .ok_or_else(|| format!("{pubkey}: not an Ed25519 public key"))?;
    let m = urmqtt_control::verify(env, &key, &read(path)?)
        .map_err(|r| format!("{path}: rejected: {}", r.reason()))?;
    println!(
        "{} seq {} valid {}..{}: {}",
        m.command.name(),
        m.seq,
        m.not_before,
        m.not_after,
        m.items
            .iter()
            .map(|i| describe(m.command, i))
            .collect::<Vec<_>>()
            .join(" ")
    );
    Ok(())
}

fn run(args: &[String]) -> Result<(), String> {
    let (cmd, rest) = args.split_first().ok_or(
        "usage: urmqtt-control revoke|unrevoke|allow|disallow|set-account|remove-account|boot-confirm|boot-rollback|publish-file|show [options] (see --help)",
    )?;
    match cmd.as_str() {
        "--help" | "-h" | "help" => {
            print!(
                "{}",
                include_str!("main.rs")
                    .lines()
                    .take_while(|l| l.starts_with("//!"))
                    .map(|l| format!(
                        "{}\n",
                        l.trim_start_matches("//!").strip_prefix(' ').unwrap_or("")
                    ))
                    .collect::<String>()
            );
            Ok(())
        }
        "publish-file" => {
            let (file, rest) = rest.split_first().ok_or("publish-file FILE")?;
            publish(&parse(rest)?, &read(file)?)
        }
        "show" => {
            let (file, rest) = rest.split_first().ok_or("show FILE")?;
            show(file, &parse(rest)?)
        }
        name => {
            let command =
                Command::from_name(name).ok_or_else(|| format!("unknown command {name:?}"))?;
            let o = parse(rest)?;
            let wire = build(command, &o)?;
            if let Some(out) = &o.out {
                std::fs::write(out, &wire).map_err(|e| format!("{out}: {e}"))?;
            }
            if o.no_publish {
                return Ok(());
            }
            publish(&o, &wire)
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("urmqtt-control: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The printed GUID and the bytes the partition table stores (ADR-298):
    /// the first three fields are little-endian.
    #[test]
    fn disk_guids_parse_in_gpt_order() {
        let g = disk_guid("c12a7328-f81f-11d2-ba4b-00a0c93ec93b").unwrap();
        assert_eq!(
            g,
            [
                0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e,
                0xc9, 0x3b
            ]
        );
        assert_eq!(guid_text(&g), "c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
        for bad in [
            "",
            "c12a7328f81f11d2ba4b00a0c93ec93b",
            "c12a7328-f81f-11d2-ba4b-00a0c93ec93",
            "x12a7328-f81f-11d2-ba4b-00a0c93ec93b",
        ] {
            assert!(disk_guid(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_boot_command_takes_exactly_one_disk_guid() {
        let key = format!(
            "{}/../../deploy/dev/control.key",
            env!("CARGO_MANIFEST_DIR")
        );
        let opts = |extra: &[&str]| {
            let mut a: Vec<String> = ["--env", "dev", "--key", &key, "--no-publish"]
                .iter()
                .map(|s| s.to_string())
                .collect();
            a.extend(extra.iter().map(|s| s.to_string()));
            parse(&a).unwrap()
        };
        let g = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";
        let wire = build(Command::BootConfirm, &opts(&["--disk-guid", g])).unwrap();
        let (body, _) = urmqtt_control::split(&wire).unwrap();
        let m = urmqtt_control::decode_body(body).unwrap();
        assert_eq!(m.command, Command::BootConfirm);
        assert_eq!(m.items, vec![disk_guid(g).unwrap()]);
        assert!(build(Command::BootRollback, &opts(&[])).is_err());
        assert!(
            build(
                Command::BootRollback,
                &opts(&["--disk-guid", g, "--id", "x"])
            )
            .is_err()
        );
        assert!(build(Command::Allow, &opts(&["--disk-guid", g])).is_err());
    }
}
