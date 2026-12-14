//! NEXT-7 (ADR-317): the kernel's outbound TLS client against our own
//! server-only TLS server. The client verifies the server's chain against
//! the configured anchors only, and its name (DNS or IP SAN); it offers no
//! certificate. Uses the dev certificates from `make certs`; skipped if they
//! are missing.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use urmqtt_tls::client::{ClientSession, MAX_PENDING_HANDSHAKE, MAX_PENDING_IN, TlsClient};
use urmqtt_tls::rng::{EntropyPool, Source};
use urmqtt_tls::{
    Event, IdentityField, RevocationList, ServerSetup, TicketKeys, TlsError, TlsServer, TlsSession,
};

fn dev() -> Option<PathBuf> {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/dev");
    d.join("ca.pem").exists().then_some(d)
}

fn setup_globals() {
    if !urmqtt_tls::rng::is_installed() {
        let mut p = EntropyPool::new();
        p.add(Source::Rndr, &[42u8; 64]);
        urmqtt_tls::rng::install(p.finish().unwrap());
    }
    urmqtt_tls::set_clock(|| {
        Some(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
    });
}

fn read(p: &Path) -> Vec<u8> {
    std::fs::read(p).unwrap()
}

fn uptime() -> u64 {
    0
}

fn sink(d: &Path) -> TlsServer {
    let ca = read(&d.join("ca.pem"));
    let cert = read(&d.join("server.pem"));
    let key = read(&d.join("server.key"));
    TlsServer::new_server_only(&ServerSetup {
        operational_ca_pems: &[&ca],
        bootstrap_ca_pems: &[],
        cert_pem: &cert,
        key_pem: &key,
        identity_field: IdentityField::Cn,
        resumption: false,
        revocations: Arc::new(RevocationList::from_hex(&[])),
        tickets: Arc::new(TicketKeys::new(urmqtt_tls::ticket::INTERVAL_S, uptime)),
    })
    .unwrap()
}

/// Runs the handshake; returns the server's application bytes, or the
/// first error of either side (client errors first).
fn handshake(c: &mut ClientSession, s: &mut TlsSession) -> Result<Vec<u8>, (bool, TlsError)> {
    let (mut to_s, mut to_c, mut app_s, mut app_c) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    c.input(&[], &mut to_s, &mut app_c).map_err(|e| (true, e))?;
    for _ in 0..10 {
        if !to_s.is_empty() {
            let data = std::mem::take(&mut to_s);
            match s.input(&data, &mut to_c, &mut app_s) {
                Ok(Event::Established { .. }) => panic!("the sink saw a client identity"),
                Ok(_) => {}
                Err(e) => return Err((false, e)),
            }
        }
        if !to_c.is_empty() {
            let data = std::mem::take(&mut to_c);
            c.input(&data, &mut to_s, &mut app_c)
                .map_err(|e| (true, e))?;
        }
        if to_s.is_empty() && to_c.is_empty() {
            break;
        }
    }
    Ok(app_s)
}

#[test]
fn verified_by_name_and_by_ip_san_data_flows_and_close_notify_ends_it() {
    let Some(d) = dev() else {
        return eprintln!("no dev certs, run make certs");
    };
    setup_globals();
    let srv = sink(&d);
    let ca = read(&d.join("ca.pem"));
    let cli = TlsClient::verifying(&[&ca]).unwrap();
    for name in ["localhost", "urmqtt.local", "127.0.0.1"] {
        let mut c = cli.connect_to(name).unwrap();
        let mut s = srv.accept().unwrap();
        // Data written before the handshake waits for it.
        let mut early = Vec::new();
        c.write(b"<14>1 early", &mut early).unwrap();
        assert!(early.is_empty());
        assert_eq!(c.pending(), 11);
        handshake(&mut c, &mut s).unwrap();
        assert!(c.is_established() && s.is_established(), "{name}");
        // The queued line went out with the client's Finished.
        let mut tx = Vec::new();
        c.write(b" and more", &mut tx).unwrap();
        assert!(!tx.is_empty());
        let (mut to_c, mut app) = (Vec::new(), Vec::new());
        s.input(&tx, &mut to_c, &mut app).unwrap();
        assert!(app.ends_with(b" and more"), "{name}: {app:?}");
        // close: a close_notify, then nothing more is taken.
        let mut tx = Vec::new();
        c.close(&mut tx).unwrap();
        assert!(c.is_closed());
        assert!(!tx.is_empty());
        let mut more = Vec::new();
        c.write(b"late", &mut more).unwrap();
        assert!(more.is_empty());
        assert_eq!(c.pending(), 0);
    }
}

#[test]
fn a_wrong_name_or_an_unknown_issuer_fails_the_handshake() {
    let Some(d) = dev() else { return };
    setup_globals();
    let srv = sink(&d);
    let ca = read(&d.join("ca.pem"));
    let other_ca = read(&d.join("ca-2.pem"));
    for (anchors, name, why) in [
        (&ca, "example.com", "not valid for name"),
        (&ca, "10.0.2.2", "not valid for name"),
        (&other_ca, "localhost", "UnknownIssuer"),
    ] {
        let cli = TlsClient::verifying(&[anchors]).unwrap();
        let mut c = cli.connect_to(name).unwrap();
        let mut s = srv.accept().unwrap();
        match handshake(&mut c, &mut s) {
            Err((true, TlsError::Handshake(m))) => assert!(m.contains(why), "{name}: {m}"),
            other => panic!("{name}: {other:?}"),
        }
        assert!(!c.is_established());
    }
}

#[test]
fn configuration_errors_are_refused() {
    setup_globals();
    assert!(matches!(
        TlsClient::verifying(&[]),
        Err(TlsError::Config("no trust anchor"))
    ));
    assert!(matches!(
        TlsClient::verifying(&[b"not a pem"]),
        Err(TlsError::Config("no trust anchor"))
    ));
    let Some(d) = dev() else { return };
    let ca = read(&d.join("ca.pem"));
    let cli = TlsClient::verifying(&[&ca]).unwrap();
    assert!(cli.connect_to("not a name!").is_err());
    assert!(cli.connect_to("").is_err());
}

#[test]
fn a_peer_that_is_not_tls_is_cut_off() {
    let Some(d) = dev() else { return };
    setup_globals();
    let ca = read(&d.join("ca.pem"));
    let cli = TlsClient::verifying(&[&ca]).unwrap();
    // Plain text instead of a ServerHello.
    let mut c = cli.connect_to("localhost").unwrap();
    let (mut tx, mut app) = (Vec::new(), Vec::new());
    c.input(&[], &mut tx, &mut app).unwrap();
    assert!(!tx.is_empty(), "a ClientHello");
    assert!(
        c.input(b"HTTP/1.1 400 Bad Request\r\n\r\n", &mut tx, &mut app)
            .is_err()
    );
    // A record header that announces more than a record may hold.
    let mut c = cli.connect_to("localhost").unwrap();
    c.input(&[], &mut tx, &mut app).unwrap();
    let mut huge = vec![22u8, 3, 3, 0xff, 0xff];
    huge.extend(std::iter::repeat_n(0u8, MAX_PENDING_IN));
    assert!(c.input(&huge, &mut tx, &mut app).is_err());
    // Trickled bytes of a plausible record are held, up to the bound.
    let mut c = cli.connect_to("localhost").unwrap();
    c.input(&[], &mut tx, &mut app).unwrap();
    let r = c.input(&[22, 3, 3, 0x40, 0x00], &mut tx, &mut app);
    assert!(r.is_ok(), "{r:?}");
    let mut res = Ok(());
    for _ in 0..(MAX_PENDING_HANDSHAKE / 1024 + 2) {
        res = c.input(&[0u8; 1024], &mut tx, &mut app);
        if res.is_err() {
            break;
        }
    }
    assert!(res.is_err(), "the pending bytes are bounded");
}

/// A server that requires a client certificate from the dev CA (what an
/// upstream broker with mutual TLS is to the export bridge, NEXT-8).
fn mtls_server(d: &Path) -> TlsServer {
    let ca = read(&d.join("ca.pem"));
    let cert = read(&d.join("server.pem"));
    let key = read(&d.join("server.key"));
    TlsServer::new(&ServerSetup {
        operational_ca_pems: &[&ca],
        bootstrap_ca_pems: &[],
        cert_pem: &cert,
        key_pem: &key,
        identity_field: IdentityField::Cn,
        resumption: false,
        revocations: Arc::new(RevocationList::from_hex(&[])),
        tickets: Arc::new(TicketKeys::new(urmqtt_tls::ticket::INTERVAL_S, uptime)),
    })
    .unwrap()
}

/// Runs the handshake against a server that asks for a certificate; returns
/// the identity the server established, or the first error (client first).
fn handshake_mtls(
    c: &mut ClientSession,
    s: &mut TlsSession,
) -> Result<Option<String>, (bool, TlsError)> {
    let (mut to_s, mut to_c, mut app_s, mut app_c) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut who = None;
    c.input(&[], &mut to_s, &mut app_c).map_err(|e| (true, e))?;
    for _ in 0..10 {
        if !to_s.is_empty() {
            let data = std::mem::take(&mut to_s);
            match s.input(&data, &mut to_c, &mut app_s) {
                Ok(Event::Established { identity, .. }) => who = Some(identity.to_string()),
                Ok(_) => {}
                Err(e) => return Err((false, e)),
            }
        }
        if !to_c.is_empty() {
            let data = std::mem::take(&mut to_c);
            c.input(&data, &mut to_s, &mut app_c)
                .map_err(|e| (true, e))?;
        }
        if to_s.is_empty() && to_c.is_empty() {
            break;
        }
    }
    Ok(who)
}

/// NEXT-8 (ADR-430): the outbound client with a client certificate. The
/// server is verified as before; it asks for a certificate and gets the
/// configured one, and the data flows.
#[test]
fn a_client_certificate_answers_a_server_that_asks_for_one() {
    let Some(d) = dev() else {
        return eprintln!("no dev certs, run make certs");
    };
    setup_globals();
    let srv = mtls_server(&d);
    let ca = read(&d.join("ca.pem"));
    let cert = read(&d.join("services/backend.pem"));
    let key = read(&d.join("services/backend.key"));
    let cli = TlsClient::verifying_with_cert(&[&ca], &cert, &key).unwrap();
    let mut c = cli.connect_to("localhost").unwrap();
    let mut s = srv.accept().unwrap();
    let who = handshake_mtls(&mut c, &mut s).unwrap();
    assert_eq!(who.as_deref(), Some("backend"));
    assert!(c.is_established() && s.is_established());
    let mut tx = Vec::new();
    c.write(b"\x10\x00", &mut tx).unwrap();
    let (mut to_c, mut app) = (Vec::new(), Vec::new());
    s.input(&tx, &mut to_c, &mut app).unwrap();
    assert_eq!(app, b"\x10\x00");
    // The same client towards a server that asks for none: nothing changes.
    let mut c = cli.connect_to("localhost").unwrap();
    let mut s = sink(&d).accept().unwrap();
    handshake(&mut c, &mut s).unwrap();
    assert!(c.is_established());
}

/// The server is verified first: a client certificate does not go to a
/// server whose certificate is from another CA or for another name.
#[test]
fn the_client_certificate_is_not_shown_to_an_unverified_server() {
    let Some(d) = dev() else { return };
    setup_globals();
    let srv = mtls_server(&d);
    let ca = read(&d.join("ca.pem"));
    let other_ca = read(&d.join("ca-2.pem"));
    let cert = read(&d.join("services/backend.pem"));
    let key = read(&d.join("services/backend.key"));
    for (anchors, name) in [(&other_ca, "localhost"), (&ca, "example.com")] {
        let cli = TlsClient::verifying_with_cert(&[anchors], &cert, &key).unwrap();
        let mut c = cli.connect_to(name).unwrap();
        let mut s = srv.accept().unwrap();
        match handshake_mtls(&mut c, &mut s) {
            Err((true, TlsError::Handshake(_))) => {}
            other => panic!("{name}: {other:?}"),
        }
        assert!(!c.is_established() && !s.is_established());
    }
}

/// A server that does not accept the client's certificate refuses the
/// handshake; the client learns it from the alert, after its own side had
/// finished (TLS 1.3 client authentication is the last flight).
#[test]
fn a_client_certificate_the_server_does_not_trust_ends_the_connection() {
    let Some(d) = dev() else { return };
    setup_globals();
    let srv = mtls_server(&d);
    let ca = read(&d.join("ca.pem"));
    let cert = read(&d.join("negative/rogue-device.pem"));
    let key = read(&d.join("negative/rogue-device.key"));
    let cli = TlsClient::verifying_with_cert(&[&ca], &cert, &key).unwrap();
    let mut c = cli.connect_to("localhost").unwrap();
    let mut s = srv.accept().unwrap();
    match handshake_mtls(&mut c, &mut s) {
        Err((false, _)) => {}
        other => panic!("{other:?}"),
    }
    assert!(!s.is_established());
}

#[test]
fn a_client_certificate_needs_its_own_key() {
    let Some(d) = dev() else { return };
    setup_globals();
    let ca = read(&d.join("ca.pem"));
    let cert = read(&d.join("services/backend.pem"));
    let key = read(&d.join("services/backend.key"));
    let other_key = read(&d.join("services/operator.key"));
    assert!(matches!(
        TlsClient::verifying_with_cert(&[&ca], &cert, &other_key),
        Err(TlsError::Config(
            "the client key does not belong to the client certificate"
        ))
    ));
    assert!(matches!(
        TlsClient::verifying_with_cert(&[&ca], b"", &key),
        Err(TlsError::Config("no client certificate in the PEM"))
    ));
    assert!(matches!(
        TlsClient::verifying_with_cert(&[&ca], &cert, b"not a key"),
        Err(TlsError::Config("client key PEM is invalid"))
    ));
    assert!(matches!(
        TlsClient::verifying_with_cert(&[], &cert, &key),
        Err(TlsError::Config("no trust anchor"))
    ));
    // The certificate where the key belongs, and the other way round.
    assert!(TlsClient::verifying_with_cert(&[&ca], &key, &cert).is_err());
}
