use proptest::prelude::*;
use urmqtt_mqtt::{Limits, Packet, QoS, decode};

use crate::{
    Bounds, CONNACK_TIMEOUT_MS, Client, ENTRY_OVERHEAD, Fault, Full, MAX_INFLIGHT, Message,
    Settings,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct Msg {
    topic: String,
    payload: Vec<u8>,
    /// 0: never.
    expires_ms: u64,
}

impl Message for Msg {
    fn topic(&self) -> &str {
        &self.topic
    }
    fn payload(&self) -> &[u8] {
        &self.payload
    }
    fn expired(&self, now_ms: u64) -> bool {
        self.expires_ms != 0 && now_ms >= self.expires_ms
    }
}

fn msg(topic: &str, payload: &[u8]) -> Msg {
    Msg {
        topic: topic.into(),
        payload: payload.into(),
        expires_ms: 0,
    }
}

fn settings() -> Settings {
    Settings {
        client_id: "site-7".into(),
        username: None,
        password: None,
        keepalive_s: 60,
        qos1: true,
        prefix: String::new(),
        bounds: Bounds {
            messages: 1000,
            bytes: 1 << 20,
        },
        full: Full::DropOldest,
    }
}

const CONNACK_OK: [u8; 4] = [0x20, 0x02, 0x00, 0x00];

fn up(set: Settings) -> Client<Msg> {
    let mut c = Client::new(set);
    let mut out = Vec::new();
    c.link_up(0, &mut out);
    c.input(&CONNACK_OK, 0).unwrap();
    assert!(c.is_up());
    c
}

/// Every packet in `bytes`, decoded by the broker's own decoder.
fn packets(mut bytes: &[u8]) -> Vec<Packet<'_>> {
    let mut v = Vec::new();
    while !bytes.is_empty() {
        let (p, n) = decode(bytes, &Limits::PROTOCOL_MAX).unwrap();
        v.push(p);
        bytes = &bytes[n..];
    }
    v
}

fn puback(id: u16) -> [u8; 4] {
    let b = id.to_be_bytes();
    [0x40, 0x02, b[0], b[1]]
}

#[test]
fn the_connect_is_a_clean_3_1_1_session_with_the_configured_identity() {
    let mut set = settings();
    set.username = Some("exporter".into());
    set.password = Some(b"s3cret".to_vec());
    set.keepalive_s = 30;
    let mut c: Client<Msg> = Client::new(set);
    let mut out = Vec::new();
    c.link_up(5, &mut out);
    let p = packets(&out);
    let [Packet::Connect(k)] = p.as_slice() else {
        panic!("{p:?}")
    };
    assert_eq!(k.protocol_level, 4);
    assert!(k.clean_session);
    assert_eq!(k.keep_alive, 30);
    assert_eq!(k.client_id, "site-7");
    assert_eq!(k.username, Some("exporter"));
    assert_eq!(k.password, Some(&b"s3cret"[..]));
    assert!(k.will.is_none());
    assert!(!c.is_up());

    // Without a user name there is no password either [MQTT-3.1.2-22].
    let mut c: Client<Msg> = Client::new(settings());
    let mut out = Vec::new();
    c.link_up(5, &mut out);
    let p = packets(&out);
    let [Packet::Connect(k)] = p.as_slice() else {
        panic!("{p:?}")
    };
    assert_eq!((k.username, k.password), (None, None));
}

#[test]
fn nothing_is_published_before_the_connack() {
    let mut c: Client<Msg> = Client::new(settings());
    c.push(msg("a/b", b"1"), QoS::AtMostOnce, false);
    let mut out = Vec::new();
    c.poll(0, 4096, true, &mut out).unwrap();
    assert!(out.is_empty(), "down: nothing");
    c.link_up(0, &mut out);
    out.clear();
    c.poll(1, 4096, true, &mut out).unwrap();
    assert!(out.is_empty(), "connecting: nothing");
    c.input(&CONNACK_OK, 2).unwrap();
    c.poll(3, 4096, true, &mut out).unwrap();
    assert_eq!(packets(&out).len(), 1);
    assert_eq!(c.stats.sessions, 1);
}

#[test]
fn qos0_leaves_the_queue_when_written_and_qos1_when_acknowledged() {
    let mut c = up(settings());
    c.push(msg("t/0", b"zero"), QoS::AtMostOnce, false);
    c.push(msg("t/1", b"one"), QoS::AtLeastOnce, true);
    // QoS 2 published here goes upstream at QoS 1.
    c.push(msg("t/2", b"two"), QoS::ExactlyOnce, false);
    assert_eq!(c.queued(), 3);
    let mut out = Vec::new();
    c.poll(1, 4096, true, &mut out).unwrap();
    let p = packets(&out);
    let [Packet::Publish(a), Packet::Publish(b), Packet::Publish(d)] = p.as_slice() else {
        panic!("{p:?}")
    };
    assert_eq!(
        (a.topic, a.payload, a.qos, a.packet_id, a.retain, a.dup),
        ("t/0", &b"zero"[..], QoS::AtMostOnce, None, false, false)
    );
    assert_eq!(
        (b.topic, b.payload, b.qos, b.packet_id, b.retain, b.dup),
        ("t/1", &b"one"[..], QoS::AtLeastOnce, Some(1), true, false)
    );
    assert_eq!(
        (d.topic, d.qos, d.packet_id),
        ("t/2", QoS::AtLeastOnce, Some(2))
    );
    assert_eq!((c.queued(), c.inflight()), (2, 2));
    assert_eq!((c.stats.sent, c.stats.acked), (3, 0));
    // The acknowledgements, the second one first.
    c.input(&puback(2), 2).unwrap();
    assert_eq!((c.queued(), c.inflight()), (1, 1));
    c.input(&puback(1), 2).unwrap();
    assert_eq!((c.queued(), c.inflight(), c.queued_bytes()), (0, 0, 0));
    assert_eq!(c.stats.acked, 2);
}

#[test]
fn with_qos_0_configured_everything_goes_at_qos_0() {
    let mut set = settings();
    set.qos1 = false;
    let mut c = up(set);
    c.push(msg("t", b"x"), QoS::AtLeastOnce, false);
    let mut out = Vec::new();
    c.poll(1, 4096, true, &mut out).unwrap();
    let p = packets(&out);
    let [Packet::Publish(a)] = p.as_slice() else {
        panic!("{p:?}")
    };
    assert_eq!((a.qos, a.packet_id), (QoS::AtMostOnce, None));
    assert_eq!(c.queued(), 0);
}

#[test]
fn the_prefix_goes_before_the_topic_and_guards_against_a_loop() {
    let mut set = settings();
    set.prefix = "site7/".into();
    let mut c = up(set);
    c.push(msg("line/1/temp", b"21"), QoS::AtMostOnce, false);
    // What comes back from the upstream under the prefix is not sent again.
    c.push(msg("site7/line/1/temp", b"21"), QoS::AtMostOnce, false);
    let mut out = Vec::new();
    c.poll(1, 4096, true, &mut out).unwrap();
    let p = packets(&out);
    let [Packet::Publish(a)] = p.as_slice() else {
        panic!("{p:?}")
    };
    assert_eq!(a.topic, "site7/line/1/temp");
    assert_eq!((c.stats.offered, c.stats.dropped_loop), (2, 1));
}

#[test]
fn at_most_the_window_is_in_flight_and_the_order_is_kept() {
    let mut c = up(settings());
    for i in 0..MAX_INFLIGHT + 5 {
        c.push(msg(&format!("t/{i}"), b"x"), QoS::AtLeastOnce, false);
    }
    // A QoS 0 message behind them waits too: the order is the order.
    c.push(msg("t/last", b"x"), QoS::AtMostOnce, false);
    let mut out = Vec::new();
    c.poll(1, 1 << 20, true, &mut out).unwrap();
    assert_eq!(packets(&out).len(), MAX_INFLIGHT);
    assert_eq!(c.inflight(), MAX_INFLIGHT);
    out.clear();
    c.poll(2, 1 << 20, true, &mut out).unwrap();
    assert!(out.is_empty());
    c.input(&puback(1), 3).unwrap();
    c.poll(3, 1 << 20, true, &mut out).unwrap();
    let p = packets(&out);
    let [Packet::Publish(a)] = p.as_slice() else {
        panic!("{p:?}")
    };
    assert_eq!(a.topic, format!("t/{MAX_INFLIGHT}"));
}

#[test]
fn what_was_in_flight_is_sent_again_with_dup_on_the_next_connection() {
    let mut c = up(settings());
    c.push(msg("t/1", b"one"), QoS::AtLeastOnce, false);
    c.push(msg("t/2", b"two"), QoS::AtLeastOnce, false);
    c.push(msg("t/3", b"three"), QoS::AtMostOnce, false);
    let mut out = Vec::new();
    // Room for the first two only.
    c.poll(1, 24, true, &mut out).unwrap();
    assert_eq!((packets(&out).len(), c.inflight(), c.queued()), (2, 2, 3));
    c.link_down();
    assert_eq!((c.inflight(), c.queued()), (0, 3));
    assert!(!c.is_up());
    out.clear();
    c.link_up(100, &mut out);
    c.input(&CONNACK_OK, 100).unwrap();
    out.clear();
    c.poll(101, 4096, true, &mut out).unwrap();
    let p = packets(&out);
    let [Packet::Publish(a), Packet::Publish(b), Packet::Publish(d)] = p.as_slice() else {
        panic!("{p:?}")
    };
    assert_eq!((a.topic, a.dup, a.qos), ("t/1", true, QoS::AtLeastOnce));
    assert_eq!((b.topic, b.dup), ("t/2", true));
    assert_eq!((d.topic, d.dup, d.qos), ("t/3", false, QoS::AtMostOnce));
    assert_eq!((c.stats.sent, c.stats.resent, c.stats.sessions), (5, 2, 2));
    // The ids of the new connection are acknowledged, not the old ones.
    c.input(&puback(a.packet_id.unwrap()), 102).unwrap();
    c.input(&puback(b.packet_id.unwrap()), 102).unwrap();
    assert_eq!(c.queued(), 0);
}

#[test]
fn a_full_queue_drops_the_oldest_waiting_message_and_counts_it() {
    let mut set = settings();
    set.bounds.messages = 4;
    let mut c = up(set);
    for i in 0..4 {
        c.push(msg(&format!("t/{i}"), b"x"), QoS::AtLeastOnce, false);
    }
    // The first is in flight: it cannot be dropped any more.
    let mut out = Vec::new();
    c.poll(1, 9, true, &mut out).unwrap();
    assert_eq!(c.inflight(), 1);
    c.push(msg("t/4", b"x"), QoS::AtLeastOnce, false);
    c.push(msg("t/5", b"x"), QoS::AtLeastOnce, false);
    assert_eq!((c.queued(), c.stats.dropped_full), (4, 2));
    out.clear();
    c.poll(2, 4096, true, &mut out).unwrap();
    let topics: Vec<String> = packets(&out)
        .iter()
        .map(|p| match p {
            Packet::Publish(p) => p.topic.to_owned(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(topics, ["t/3", "t/4", "t/5"]);
}

#[test]
fn a_full_queue_with_drop_newest_keeps_what_it_has() {
    let mut set = settings();
    set.bounds.messages = 2;
    set.full = Full::DropNewest;
    let mut c = up(set);
    for i in 0..5 {
        c.push(msg(&format!("t/{i}"), b"x"), QoS::AtMostOnce, false);
    }
    assert_eq!((c.queued(), c.stats.dropped_full), (2, 3));
    let mut out = Vec::new();
    c.poll(1, 4096, true, &mut out).unwrap();
    let p = packets(&out);
    let [Packet::Publish(a), Packet::Publish(b)] = p.as_slice() else {
        panic!("{p:?}")
    };
    assert_eq!((a.topic, b.topic), ("t/0", "t/1"));
}

#[test]
fn the_byte_bound_counts_topic_payload_and_overhead() {
    let mut set = settings();
    let one = 3 + 100 + ENTRY_OVERHEAD;
    set.bounds = Bounds {
        messages: 1000,
        bytes: 3 * one,
    };
    let mut c: Client<Msg> = Client::new(set);
    for i in 0..10 {
        c.push(msg(&format!("t/{i}"), &[0u8; 100]), QoS::AtMostOnce, false);
        assert!(c.queued_bytes() <= 3 * one);
    }
    assert_eq!((c.queued(), c.queued_bytes()), (3, 3 * one));
    assert_eq!(c.stats.dropped_full, 7);
    // Larger than the whole bound: never queued, and nothing is dropped
    // for it.
    c.push(msg("big", &vec![0u8; 3 * one]), QoS::AtMostOnce, false);
    assert_eq!((c.queued(), c.stats.dropped_too_large), (3, 1));
    assert_eq!(c.stats.dropped_full, 7);
}

#[test]
fn when_only_messages_in_flight_are_left_the_new_one_is_dropped() {
    let mut set = settings();
    set.bounds.messages = 2;
    let mut c = up(set);
    c.push(msg("t/0", b"x"), QoS::AtLeastOnce, false);
    c.push(msg("t/1", b"x"), QoS::AtLeastOnce, false);
    let mut out = Vec::new();
    c.poll(1, 4096, true, &mut out).unwrap();
    assert_eq!(c.inflight(), 2);
    c.push(msg("t/2", b"x"), QoS::AtLeastOnce, false);
    assert_eq!((c.queued(), c.inflight(), c.stats.dropped_full), (2, 2, 1));
    c.input(&puback(1), 2).unwrap();
    c.input(&puback(2), 2).unwrap();
    assert_eq!(c.queued(), 0);
}

#[test]
fn an_expired_message_is_dropped_instead_of_sent() {
    let mut c = up(settings());
    let mut m = msg("t/old", b"x");
    m.expires_ms = 50;
    c.push(m, QoS::AtLeastOnce, false);
    c.push(msg("t/new", b"x"), QoS::AtMostOnce, false);
    let mut out = Vec::new();
    c.poll(60, 4096, true, &mut out).unwrap();
    let p = packets(&out);
    let [Packet::Publish(a)] = p.as_slice() else {
        panic!("{p:?}")
    };
    assert_eq!(a.topic, "t/new");
    assert_eq!(c.stats.dropped_expired, 1);
}

#[test]
fn a_topic_too_long_with_the_prefix_is_dropped() {
    let mut set = settings();
    set.prefix = "p/".into();
    set.bounds.bytes = 1 << 24;
    let mut c = up(set);
    c.push(msg(&"a".repeat(65_534), b"x"), QoS::AtMostOnce, false);
    assert_eq!((c.queued(), c.stats.dropped_too_large), (0, 1));
    c.push(msg(&"a".repeat(65_533), b"x"), QoS::AtMostOnce, false);
    assert_eq!(c.queued(), 1);
    let mut out = Vec::new();
    c.poll(1, 1 << 20, true, &mut out).unwrap();
    assert_eq!(packets(&out).len(), 1);
}

#[test]
fn room_is_respected_and_one_large_message_goes_alone_into_a_drained_link() {
    let mut c = up(settings());
    c.push(msg("t/big", &[7u8; 5000]), QoS::AtMostOnce, false);
    c.push(msg("t/small", b"x"), QoS::AtMostOnce, false);
    let mut out = Vec::new();
    // Not drained: the large one waits, and the small one behind it.
    c.poll(1, 1000, false, &mut out).unwrap();
    assert!(out.is_empty());
    // No room at all: nothing, drained or not.
    c.poll(1, 0, true, &mut out).unwrap();
    assert!(out.is_empty());
    c.poll(2, 1000, true, &mut out).unwrap();
    let p = packets(&out);
    let [Packet::Publish(a)] = p.as_slice() else {
        panic!("{p:?}")
    };
    assert_eq!((a.topic, a.payload.len()), ("t/big", 5000));
    out.clear();
    c.poll(3, 1000, false, &mut out).unwrap();
    assert_eq!(packets(&out).len(), 1);
    assert!(out.len() <= 1000);
}

#[test]
fn a_refused_connack_is_a_fault_with_its_code() {
    for code in 1..=5u8 {
        let mut c: Client<Msg> = Client::new(settings());
        let mut out = Vec::new();
        c.link_up(0, &mut out);
        assert_eq!(
            c.input(&[0x20, 0x02, 0x00, code], 1),
            Err(Fault::Refused(code))
        );
        assert!(!c.is_up());
        assert_eq!((c.stats.refused, c.stats.sessions), (1, 0));
    }
}

#[test]
fn what_a_server_may_not_send_is_a_protocol_fault() {
    let cases: &[(&[u8], bool)] = &[
        // (bytes, sent after the CONNACK)
        (&[0x20, 0x02, 0x01, 0x00], false), // session present on a clean session
        (&[0x40, 0x02, 0x00, 0x01], false), // PUBACK before CONNACK
        (&[0xd0, 0x00], false),             // PINGRESP before CONNACK
        (&[0x20, 0x02, 0x00, 0x00], true),  // a second CONNACK
        (&[0x40, 0x02, 0x00, 0x09], true),  // PUBACK for an id not in flight
        (&[0x30, 0x05, 0x00, 0x01, b'a', b'x', b'y'], true), // a PUBLISH
        (&[0x30, 0x02, 0x00, 0x00], true),  // a PUBLISH that fits four bytes
        (&[0x90, 0x03, 0x00, 0x01, 0x00], true), // SUBACK
        (&[0x50, 0x02, 0x00, 0x01], true),  // PUBREC
        (&[0x62, 0x02, 0x00, 0x01], true),  // PUBREL
        (&[0x70, 0x02, 0x00, 0x01], true),  // PUBCOMP
        (&[0xb0, 0x02, 0x00, 0x01], true),  // UNSUBACK
        (&[0xc0, 0x00], true),              // PINGREQ
        (&[0xe0, 0x00], true),              // DISCONNECT
        (&[0x00, 0x00], true),              // packet type 0
        (&[0xf0, 0x00], true),              // packet type 15
        (&[0x20, 0x02, 0x00, 0x06], false), // CONNACK with an unknown code
        (&[0x20, 0x02, 0x02, 0x00], false), // CONNACK with reserved flag bits
        (&[0x21, 0x02, 0x00, 0x00], false), // CONNACK with header flags
        (&[0x40, 0x02, 0x00, 0x00], true),  // PUBACK with packet id 0
        (&[0x40, 0x03, 0x00, 0x01, 0x00], true), // a PUBACK one byte too long
        (&[0x40, 0x01, 0x01], true),        // a PUBACK one byte too short
        (&[0xd0, 0x01, 0x00], true),        // a PINGRESP with a body
        (&[0x40, 0x80, 0x80, 0x80, 0x01], true), // a remaining length of 2 MiB
        (&[0x40, 0xff, 0xff, 0xff, 0xff], true), // a remaining length that never ends
        (&[0x40, 0x82, 0x00], true),        // a non-minimal remaining length
    ];
    for (bytes, after) in cases {
        let mut c: Client<Msg> = Client::new(settings());
        let mut out = Vec::new();
        c.link_up(0, &mut out);
        if *after {
            c.input(&CONNACK_OK, 0).unwrap();
        }
        // Whole, and byte by byte.
        let whole = c.input(bytes, 1);
        assert!(
            matches!(whole, Err(Fault::Protocol(_))),
            "{bytes:02x?}: {whole:?}"
        );
        assert!(!c.is_up());
        assert_eq!(c.stats.protocol_errors, 1);
        let mut c: Client<Msg> = Client::new(settings());
        c.link_up(0, &mut out);
        if *after {
            c.input(&CONNACK_OK, 0).unwrap();
        }
        let mut got = Ok(());
        for b in *bytes {
            got = c.input(&[*b], 1);
            if got.is_err() {
                break;
            }
        }
        assert_eq!(got, whole, "{bytes:02x?} byte by byte");
    }
}

#[test]
fn packets_split_anywhere_are_read_and_a_pingresp_is_fine() {
    let mut c = up(settings());
    c.push(msg("t", b"x"), QoS::AtLeastOnce, false);
    c.push(msg("t", b"y"), QoS::AtLeastOnce, false);
    let mut out = Vec::new();
    c.poll(1, 4096, true, &mut out).unwrap();
    let mut stream = Vec::new();
    stream.extend_from_slice(&[0xd0, 0x00]);
    stream.extend_from_slice(&puback(1));
    stream.extend_from_slice(&[0xd0, 0x00]);
    stream.extend_from_slice(&puback(2));
    for cut in 0..=stream.len() {
        let mut k = up(settings());
        k.push(msg("t", b"x"), QoS::AtLeastOnce, false);
        k.push(msg("t", b"y"), QoS::AtLeastOnce, false);
        let mut o = Vec::new();
        k.poll(1, 4096, true, &mut o).unwrap();
        k.input(&stream[..cut], 2).unwrap();
        k.input(&stream[cut..], 2).unwrap();
        assert_eq!((k.queued(), k.stats.acked), (0, 2), "cut at {cut}");
    }
    // After a fault nothing more is read (the connection is ending).
    assert!(c.input(&[0x30, 0x00], 2).is_err());
    assert_eq!(c.input(&puback(1), 2), Ok(()));
    assert_eq!(c.stats.acked, 0);
}

#[test]
fn no_connack_in_time_is_a_timeout() {
    let mut c: Client<Msg> = Client::new(settings());
    let mut out = Vec::new();
    c.link_up(1000, &mut out);
    out.clear();
    assert_eq!(
        c.poll(1000 + CONNACK_TIMEOUT_MS - 1, 4096, true, &mut out),
        Ok(())
    );
    assert_eq!(
        c.poll(1000 + CONNACK_TIMEOUT_MS, 4096, true, &mut out),
        Err(Fault::Timeout("no CONNACK"))
    );
    assert!(out.is_empty());
    assert_eq!(c.stats.timeouts, 1);
}

#[test]
fn the_keep_alive_pings_and_a_silent_upstream_is_a_timeout() {
    let mut set = settings();
    set.keepalive_s = 10;
    let mut c = up(set);
    let mut out = Vec::new();
    c.poll(9_999, 4096, true, &mut out).unwrap();
    assert!(out.is_empty());
    c.poll(10_000, 4096, true, &mut out).unwrap();
    assert_eq!(out, [0xc0, 0x00]);
    // One ping per interval, not one per poll.
    out.clear();
    c.poll(10_001, 4096, true, &mut out).unwrap();
    assert!(out.is_empty());
    c.input(&[0xd0, 0x00], 10_050).unwrap();
    c.poll(19_999, 4096, true, &mut out).unwrap();
    assert!(out.is_empty());
    c.poll(20_050, 4096, true, &mut out).unwrap();
    assert_eq!(out, [0xc0, 0x00]);
    assert_eq!(c.stats.pings, 2);
    // No answer any more: two intervals after the last byte it is over.
    out.clear();
    assert_eq!(c.poll(30_049, 4096, true, &mut out), Ok(()));
    assert!(matches!(
        c.poll(30_050, 4096, true, &mut out),
        Err(Fault::Timeout(_))
    ));
    assert!(!c.is_up());
}

#[test]
fn qos0_traffic_does_not_hide_a_silent_upstream() {
    let mut set = settings();
    set.keepalive_s = 10;
    let mut c = up(set);
    let mut out = Vec::new();
    let mut pings = 0;
    let mut fault = None;
    for t in (0..40_000u64).step_by(500) {
        c.push(msg("t", b"x"), QoS::AtMostOnce, false);
        out.clear();
        match c.poll(t, 4096, true, &mut out) {
            Ok(()) => {
                pings += packets(&out)
                    .iter()
                    .filter(|p| **p == Packet::PingReq)
                    .count()
            }
            Err(f) => {
                fault = Some((t, f));
                break;
            }
        }
    }
    assert_eq!(
        pings, 1,
        "a PINGREQ after an interval without a byte from the upstream"
    );
    assert!(
        matches!(fault, Some((20_000, Fault::Timeout(_)))),
        "{fault:?}"
    );
}

#[test]
fn a_missing_puback_is_a_timeout_even_if_pings_are_answered() {
    let mut set = settings();
    set.keepalive_s = 15;
    let mut c = up(set);
    c.push(msg("t", b"x"), QoS::AtLeastOnce, false);
    let mut out = Vec::new();
    c.poll(0, 4096, true, &mut out).unwrap();
    let mut fault = None;
    for t in (1_000..60_000u64).step_by(1_000) {
        out.clear();
        match c.poll(t, 4096, true, &mut out) {
            Ok(()) => {
                if out == [0xc0, 0x00] {
                    c.input(&[0xd0, 0x00], t).unwrap();
                }
            }
            Err(f) => {
                fault = Some((t, f));
                break;
            }
        }
    }
    assert_eq!(fault, Some((30_000, Fault::Timeout("no PUBACK"))));
    // The message is still there, for the next connection.
    assert_eq!((c.queued(), c.inflight()), (1, 0));
}

#[test]
fn packet_ids_wrap_and_skip_the_ones_in_flight() {
    let mut c = up(settings());
    // One message stays in flight with id 1 while the ids go around.
    c.push(msg("stuck", b"x"), QoS::AtLeastOnce, false);
    let mut out = Vec::new();
    c.poll(0, 4096, true, &mut out).unwrap();
    let mut last = 1u16;
    for _ in 0..70_000u32 {
        c.push(msg("t", b""), QoS::AtLeastOnce, false);
        out.clear();
        c.poll(0, 4096, true, &mut out).unwrap();
        let p = packets(&out);
        let [Packet::Publish(a)] = p.as_slice() else {
            panic!("{p:?}")
        };
        let id = a.packet_id.unwrap();
        assert!(id != 1 && id != 0, "id {id} after {last}");
        last = id;
        c.input(&puback(id), 0).unwrap();
    }
    assert_eq!(c.inflight(), 1);
}

#[derive(Debug, Clone)]
enum Op {
    Push { topic: u8, len: u16, qos: u8 },
    Poll { dt: u16, room: u16, drained: bool },
    Input(Vec<u8>),
    Ack,
    Down,
    Up,
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (any::<u8>(), 0..600u16, 0..3u8).prop_map(|(topic, len, qos)| Op::Push { topic, len, qos }),
        3 => (0..3000u16, 0..2000u16, any::<bool>()).prop_map(|(dt, room, drained)| Op::Poll { dt, room, drained }),
        1 => proptest::collection::vec(any::<u8>(), 0..12).prop_map(Op::Input),
        2 => Just(Op::Ack),
        1 => Just(Op::Down),
        1 => Just(Op::Up),
    ]
}

proptest! {
    /// Whatever happens, in any order: the queue stays within both bounds,
    /// the window within its size, every byte written is a well-formed
    /// CONNECT, PUBLISH or PINGREQ, a poll writes no more than its room
    /// (but for one message into a drained link), and every message offered
    /// is either queued, sent at QoS 0, acknowledged or counted as dropped.
    #[test]
    fn the_bounds_hold_and_every_message_is_accounted_for(
        ops in proptest::collection::vec(op(), 1..200),
        newest in any::<bool>(),
        qos1 in any::<bool>(),
    ) {
        let bounds = Bounds { messages: 20, bytes: 4000 };
        let mut set = settings();
        set.bounds = bounds;
        set.qos1 = qos1;
        set.keepalive_s = 5;
        set.full = if newest { Full::DropNewest } else { Full::DropOldest };
        let mut c: Client<Msg> = Client::new(set);
        let mut now = 0u64;
        let mut ids: Vec<u16> = Vec::new();
        let mut qos0_sent = 0u64;
        for o in ops {
            match o {
                Op::Push { topic, len, qos } => {
                    let q = QoS::from_bits(qos).unwrap();
                    c.push(msg(&format!("t/{topic}"), &vec![0u8; usize::from(len)]), q, false);
                }
                Op::Poll { dt, room, drained } => {
                    now += u64::from(dt);
                    let mut out = Vec::new();
                    let r = c.poll(now, usize::from(room), drained, &mut out);
                    let p = packets(&out);
                    if r.is_err() { ids.clear(); }
                    let mut publishes = 0;
                    for k in &p {
                        match k {
                            Packet::Publish(k) => {
                                publishes += 1;
                                match k.packet_id {
                                    Some(id) => {
                                        prop_assert!(!ids.contains(&id), "id {} twice in flight", id);
                                        ids.push(id);
                                    }
                                    None => qos0_sent += 1,
                                }
                            }
                            Packet::PingReq => {}
                            other => prop_assert!(false, "{:?}", other),
                        }
                    }
                    prop_assert!(out.len() <= usize::from(room) || (drained && publishes == 1 && p.len() == 1));
                }
                Op::Input(bytes) => {
                    if c.input(&bytes, now).is_err() { ids.clear(); }
                }
                Op::Ack => {
                    // (Random input may have acknowledged it already: then
                    // this one is a fault, like any PUBACK nobody waits for.)
                    if let Some(id) = ids.pop()
                        && c.input(&puback(id), now).is_err()
                    {
                        ids.clear();
                    }
                }
                Op::Down => { c.link_down(); ids.clear(); }
                Op::Up => {
                    let mut out = Vec::new();
                    c.link_up(now, &mut out);
                    prop_assert!(matches!(packets(&out).as_slice(), [Packet::Connect(_)]));
                    ids.clear();
                    let _ = c.input(&CONNACK_OK, now);
                }
            }
            prop_assert!(c.queued() <= bounds.messages);
            prop_assert!(c.queued_bytes() <= bounds.bytes);
            prop_assert!(c.inflight() <= MAX_INFLIGHT.min(c.queued()));
            let s = c.stats;
            prop_assert_eq!(
                s.offered,
                c.queued() as u64 + qos0_sent + s.acked + s.dropped_full + s.dropped_expired
                    + s.dropped_loop + s.dropped_too_large
            );
        }
    }
}
