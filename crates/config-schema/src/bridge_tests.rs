//! NEXT-8, ADR-432: the `[bridge]` section (the export bridge to one upstream
//! broker) through the TOML path. A configuration without it is the blob it
//! always was; with an upstream it needs format 24; the strict parser and
//! the kernel's blob check accept and refuse the same values; the trust
//! anchors and the client certificate are read and checked like the
//! operational CAs and the server certificate, and the password comes from
//! a file.

use std::path::PathBuf;

use urmqtt_cfg::blob::Blob;
use urmqtt_cfg::build::Builder;
use urmqtt_cfg::fields::tag;

use crate::pack::{PackOptions, pack, schema_json};
use crate::{BridgeQueueFull, ConfigError, parse};

const NOW: u64 = 1_800_000_000;

fn dev(name: &str) -> Option<Vec<u8>> {
    std::fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../deploy/dev")
            .join(name),
    )
    .ok()
}

fn pack_with(text: &str, certs: bool) -> Result<Vec<u8>, Vec<ConfigError>> {
    let mut read = |name: &str| match name {
        "up-ca.pem" if certs => dev("ca.pem").ok_or_else(|| "no dev certs".to_owned()),
        "bridge.pem" if certs => {
            dev("services/backend.pem").ok_or_else(|| "no dev certs".to_owned())
        }
        "bridge.key" if certs => {
            dev("services/backend.key").ok_or_else(|| "no dev certs".to_owned())
        }
        "password" => Ok(b"s3cret\n".to_vec()),
        "password-crlf" => Ok(b"s3cret\r\n".to_vec()),
        "password-two-lines" => Ok(b"s3cret\n\n".to_vec()),
        "empty" => Ok(b"\n".to_vec()),
        "long" => Ok(vec![b'x'; 1025]),
        "not-a-cert.pem" => Ok(b"hello".to_vec()),
        _ => Err("no such file in this test".to_owned()),
    };
    pack(
        text,
        PackOptions {
            read: &mut read,
            now_unix: NOW,
            env: None,
        },
    )
}

fn keys(r: Result<Vec<u8>, Vec<ConfigError>>) -> Vec<String> {
    match r {
        Ok(_) => Vec::new(),
        Err(e) => e.into_iter().map(|e| e.path).collect(),
    }
}

const LEAST: &str = "upstream = \"192.0.2.10:8883\"\nca = [\"up-ca.pem\"]\nclient_id = \"site-7\"\ntopics = [\"sensors/#\"]";

/// Off by default, also in the shipped development and benchmark
/// configurations; the defaults written out change nothing.
#[test]
fn off_by_default_and_the_blob_is_unchanged() {
    for (env, text) in [
        ("dev", include_str!("../../../deploy/dev/config.toml")),
        ("prod", include_str!("../../../deploy/bench/config.toml")),
    ] {
        let g = parse(env, text).unwrap().bridge;
        assert!(
            g.upstream.is_none() && g.topics.is_empty() && g.ca.is_empty(),
            "{env}"
        );
        assert_eq!(
            (
                g.qos,
                g.queue_messages,
                g.queue_kb,
                g.queue_full,
                g.keepalive_s
            ),
            (1, 1024, 1024, BridgeQueueFull::DropOldest, 60),
            "{env}"
        );
    }
    let blob = pack_with(
        "[bridge]\nupstream = \"\"\nname = \"\"\nca = []\ncert = \"\"\nkey = \"\"\nclient_id = \"\"\nusername = \"\"\npassword_file = \"\"\ntopics = []\nprefix = \"\"\nqos = 1\nqueue_messages = 1024\nqueue_kb = 1024\nqueue_full = \"drop_oldest\"\nkeepalive_s = 60\nignore_from = []\n",
        false,
    )
    .unwrap();
    assert_eq!(blob, Builder::new().finish(false).unwrap());
    assert_eq!(Blob::parse(&blob).unwrap().version(), 2);
}

/// An upstream with what it needs: format 24, the files in the blob, and a
/// release kernel's check accepts it.
#[test]
fn an_upstream_needs_format_24_and_carries_its_files() {
    let Some(ca) = dev("ca.pem") else {
        return eprintln!("no dev certs, run make certs");
    };
    let blob = pack_with(&format!("[bridge]\n{LEAST}\n"), true).unwrap();
    let b = Blob::parse(&blob).unwrap();
    assert_eq!((b.version(), b.present().count()), (24, 4));
    assert_eq!(b.addr(tag::BR_UPSTREAM), Some(([192, 0, 2, 10], 8883)));
    assert_eq!(b.bins(tag::BR_CA).collect::<Vec<_>>(), [&ca[..]]);
    assert_eq!(b.str(tag::BR_CLIENT_ID), "site-7");
    assert_eq!(b.strs(tag::BR_TOPICS).collect::<Vec<_>>(), ["sensors/#"]);
    urmqtt_cfg::check::check(&b, false).expect("a release kernel accepts it");
    // Everything set.
    let full = format!(
        "[bridge]\n{LEAST}\nname = \"mqtt.example.com\"\ncert = \"bridge.pem\"\nkey = \"bridge.key\"\nusername = \"exporter\"\npassword_file = \"password\"\nprefix = \"site7/\"\nqos = 0\nqueue_messages = 64\nqueue_kb = 128\nqueue_full = \"drop_newest\"\nkeepalive_s = 30\nignore_from = [\"upstream-bridge\"]\n"
    );
    let blob = pack_with(&full, true).unwrap();
    let b = Blob::parse(&blob).unwrap();
    assert_eq!((b.version(), b.present().count()), (24, 16));
    assert_eq!(b.str(tag::BR_NAME), "mqtt.example.com");
    assert_eq!(
        b.bin(tag::BR_CERT),
        &dev("services/backend.pem").unwrap()[..]
    );
    assert_eq!(
        b.bin(tag::BR_KEY),
        &dev("services/backend.key").unwrap()[..]
    );
    assert_eq!(b.str(tag::BR_USERNAME), "exporter");
    // The password is the file without its line end.
    assert_eq!(b.bin(tag::BR_PASSWORD), b"s3cret");
    assert_eq!(b.str(tag::BR_PREFIX), "site7/");
    assert_eq!(
        (
            b.uint(tag::BR_QOS),
            b.uint(tag::BR_QUEUE_MESSAGES),
            b.uint(tag::BR_QUEUE_KB),
            b.variant(tag::BR_QUEUE_FULL),
            b.uint(tag::BR_KEEPALIVE)
        ),
        (0, 64, 128, 1, 30)
    );
    assert_eq!(
        b.strs(tag::BR_IGNORE_FROM).collect::<Vec<_>>(),
        ["upstream-bridge"]
    );
    urmqtt_cfg::check::check(&b, false).expect("a release kernel accepts it");
    // A CRLF line end is one line end; a second line end is part of the
    // password.
    for (file, want) in [
        ("password-crlf", &b"s3cret"[..]),
        ("password-two-lines", b"s3cret\n"),
    ] {
        let blob = pack_with(
            &format!("[bridge]\n{LEAST}\nusername = \"u\"\npassword_file = \"{file}\"\n"),
            true,
        )
        .unwrap();
        assert_eq!(Blob::parse(&blob).unwrap().bin(tag::BR_PASSWORD), want);
    }
}

/// Every refusal names its key, in the TOML path as in the blob check.
#[test]
fn refusals_name_their_keys() {
    if dev("ca.pem").is_none() {
        return eprintln!("no dev certs, run make certs");
    }
    let with = |extra: &str| format!("[bridge]\n{LEAST}\n{extra}\n");
    let without = |drop: &str, extra: &str| {
        let kept: Vec<&str> = LEAST.lines().filter(|l| !l.starts_with(drop)).collect();
        format!("[bridge]\n{}\n{extra}\n", kept.join("\n"))
    };
    for (text, key) in [
        // What an upstream needs.
        (without("ca", ""), "bridge.ca"),
        (without("client_id", ""), "bridge.client_id"),
        (without("topics", ""), "bridge.topics"),
        // The address.
        (
            without("upstream", "upstream = \"192.0.2.10\""),
            "bridge.upstream",
        ),
        (
            without("upstream", "upstream = \"mqtt.example.com:8883\""),
            "bridge.upstream",
        ),
        (
            without("upstream", "upstream = \"192.0.2.10:0\""),
            "bridge.upstream",
        ),
        (
            without("upstream", "upstream = \"127.0.0.1:8883\""),
            "bridge.upstream",
        ),
        (
            without("upstream", "upstream = \"224.0.0.9:8883\""),
            "bridge.upstream",
        ),
        (
            // The broker's own address.
            format!(
                "[network]\nmode = \"static\"\naddress = \"192.0.2.10/24\"\ngateway = \"192.0.2.1\"\n{}",
                with("")
            ),
            "bridge.upstream",
        ),
        (with("name = \"bad name\""), "bridge.name"),
        (with("name = \"192.0.2.10\""), "bridge.name"),
        // The files.
        (without("ca", "ca = [\"not-a-cert.pem\"]"), "bridge.ca"),
        (without("ca", "ca = [\"missing.pem\"]"), "bridge.ca"),
        (
            without("ca", &format!("ca = [{}]", ["\"up-ca.pem\""; 9].join(", "))),
            "bridge.ca",
        ),
        (with("cert = \"bridge.pem\""), "bridge.cert"),
        (with("key = \"bridge.key\""), "bridge.cert"),
        (
            with("cert = \"bridge.key\"\nkey = \"bridge.key\""),
            "bridge.cert",
        ),
        (
            with("cert = \"bridge.pem\"\nkey = \"bridge.pem\""),
            "bridge.key",
        ),
        (
            with("cert = \"missing.pem\"\nkey = \"bridge.key\""),
            "bridge.cert",
        ),
        // The session.
        (
            without("client_id", "client_id = \"site 7\""),
            "bridge.client_id",
        ),
        (
            without("client_id", &format!("client_id = \"{}\"", "a".repeat(65))),
            "bridge.client_id",
        ),
        (with("username = \"a\\nb\""), "bridge.username"),
        (with("password_file = \"password\""), "bridge.password_file"),
        (
            with("username = \"u\"\npassword_file = \"empty\""),
            "bridge.password_file",
        ),
        (
            with("username = \"u\"\npassword_file = \"long\""),
            "bridge.password_file",
        ),
        (
            with("username = \"u\"\npassword_file = \"missing\""),
            "bridge.password_file",
        ),
        // The topics.
        (
            without("topics", "topics = [\"a/#/b\"]"),
            "bridge.topics[0]",
        ),
        (
            without("topics", "topics = [\"a\", \"$SYS/#\"]"),
            "bridge.topics[1]",
        ),
        (
            without("topics", "topics = [\"$share/g/a\"]"),
            "bridge.topics[0]",
        ),
        (
            without("topics", "topics = [\"$urmqtt/control\"]"),
            "bridge.topics[0]",
        ),
        (
            without("topics", "topics = [\"a/{id}\"]"),
            "bridge.topics[0]",
        ),
        (
            without("topics", "topics = [\"a/#\", \"a/#\"]"),
            "bridge.topics[1]",
        ),
        (
            without(
                "topics",
                &format!("topics = [{}]", ["\"a\""; 17].join(", ")),
            ),
            "bridge.topics",
        ),
        (with("prefix = \"site/+/\""), "bridge.prefix"),
        (with("prefix = \"$SYS/\""), "bridge.prefix"),
        (
            with(&format!("prefix = \"{}\"", "a".repeat(129))),
            "bridge.prefix",
        ),
        (with("ignore_from = [\"up*\"]"), "bridge.ignore_from[0]"),
        (
            with("ignore_from = [\"a\", \"a\"]"),
            "bridge.ignore_from[1]",
        ),
        // The ranges.
        (with("qos = 2"), "bridge.qos"),
        (with("queue_messages = 63"), "bridge.queue_messages"),
        (with("queue_messages = 65537"), "bridge.queue_messages"),
        (with("queue_kb = 63"), "bridge.queue_kb"),
        (with("queue_kb = 16384"), "bridge.queue_kb"),
        (with("keepalive_s = 4"), "bridge.keepalive_s"),
        (with("keepalive_s = 3601"), "bridge.keepalive_s"),
        // The bridge's keys without an upstream.
        (
            "[bridge]\nname = \"mqtt.example.com\"\n".to_owned(),
            "bridge.name",
        ),
        ("[bridge]\nca = [\"up-ca.pem\"]\n".to_owned(), "bridge.ca"),
        (
            "[bridge]\ncert = \"bridge.pem\"\n".to_owned(),
            "bridge.cert",
        ),
        ("[bridge]\nkey = \"bridge.key\"\n".to_owned(), "bridge.key"),
        (
            "[bridge]\nclient_id = \"site-7\"\n".to_owned(),
            "bridge.client_id",
        ),
        ("[bridge]\nusername = \"u\"\n".to_owned(), "bridge.username"),
        (
            "[bridge]\npassword_file = \"password\"\n".to_owned(),
            "bridge.password_file",
        ),
        ("[bridge]\ntopics = [\"a\"]\n".to_owned(), "bridge.topics"),
        ("[bridge]\nprefix = \"p/\"\n".to_owned(), "bridge.prefix"),
        ("[bridge]\nqos = 0\n".to_owned(), "bridge.qos"),
        (
            "[bridge]\nqueue_messages = 64\n".to_owned(),
            "bridge.queue_messages",
        ),
        ("[bridge]\nqueue_kb = 64\n".to_owned(), "bridge.queue_kb"),
        (
            "[bridge]\nqueue_full = \"drop_newest\"\n".to_owned(),
            "bridge.queue_full",
        ),
        (
            "[bridge]\nkeepalive_s = 30\n".to_owned(),
            "bridge.keepalive_s",
        ),
        (
            "[bridge]\nignore_from = [\"a\"]\n".to_owned(),
            "bridge.ignore_from",
        ),
    ] {
        let got = keys(pack_with(&text, true));
        assert!(got.iter().any(|k| k == key), "{text}: {got:?}");
    }
    // An unknown key and an unknown policy are refused by the strict parser.
    assert!(pack_with(&with("subscribe = [\"#\"]"), true).is_err());
    assert!(pack_with(&with("queue_full = \"block\""), true).is_err());
    // A queue of 16 MiB is fine in a heap of 128 MiB.
    assert!(
        pack_with(
            &format!(
                "[memory]\nkernel_heap_mb = 128\n{}",
                with("queue_kb = 16384")
            ),
            true
        )
        .is_ok()
    );
}

/// The TOML path and the kernel's check agree on blobs made directly.
#[test]
fn the_blob_check_refuses_what_the_toml_path_refuses() {
    let pem = b"-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n".to_vec();
    let check = |b: &Builder| b.finish(false).map_err(|e| e.key);
    let mut b = Builder::new();
    b.addr(tag::BR_UPSTREAM, [192, 0, 2, 10], 8883).unwrap();
    assert_eq!(check(&b), Err("bridge.ca"));
    b.bins(tag::BR_CA, std::slice::from_ref(&pem)).unwrap();
    assert_eq!(check(&b), Err("bridge.client_id"));
    b.str(tag::BR_CLIENT_ID, "site-7").unwrap();
    assert_eq!(check(&b), Err("bridge.topics"));
    b.strs(tag::BR_TOPICS, &["sensors/#"]).unwrap();
    assert!(check(&b).is_ok());
    b.strs(tag::BR_TOPICS, &["$SYS/#"]).unwrap();
    assert_eq!(check(&b), Err("bridge.topics"));
    let mut b = Builder::new();
    b.strs(tag::BR_TOPICS, &["sensors/#"]).unwrap();
    assert_eq!(check(&b), Err("bridge.topics"));
}

/// The form and `urmqtt-config schema` get the keys from the schema: format
/// 24, in their own section.
#[test]
fn the_schema_describes_the_keys() {
    let s = schema_json();
    for key in [
        "bridge.upstream",
        "bridge.name",
        "bridge.ca",
        "bridge.cert",
        "bridge.key",
        "bridge.client_id",
        "bridge.username",
        "bridge.password_file",
        "bridge.topics",
        "bridge.prefix",
        "bridge.qos",
        "bridge.queue_messages",
        "bridge.queue_kb",
        "bridge.queue_full",
        "bridge.keepalive_s",
        "bridge.ignore_from",
    ] {
        let at = s
            .find(&format!("\"key\":\"{key}\""))
            .unwrap_or_else(|| panic!("{key}"));
        let rest = &s[at..];
        let end = rest.find('}').unwrap();
        assert!(
            rest[..end].contains("\"since\":24"),
            "{key}: {}",
            &rest[..end]
        );
    }
}
