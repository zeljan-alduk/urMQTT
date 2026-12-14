//! The export bridge's MQTT client (NEXT-8, ADR-431, ADR-433): everything
//! the upstream broker can make it read, and the queue behind it.
//!
//! The input is a small program. Its first bytes choose the settings (QoS
//! cap, drop policy, topic prefix, keep-alive); the rest are steps: bytes
//! from the upstream in chunks of any size (`Client::input`, the only parser
//! of upstream data), a new connection, a lost one, a message to export, a
//! clock step with some room to write. After a new connection a step may
//! hand over a well-formed CONNACK or the PUBACK of a packet in flight, so
//! the fuzzer reaches the established state and the acknowledgement path
//! without having to guess packet ids.
//!
//! The client must never panic, and after every step:
//!
//! - the queue is within both bounds (messages and bytes) and the window of
//!   unacknowledged QoS 1 messages within `MAX_INFLIGHT`;
//! - every byte it wrote is a well-formed MQTT 3.1.1 CONNECT, PUBLISH or
//!   PINGREQ (checked with the broker's own decoder), no packet id is in
//!   flight twice, a QoS 0 PUBLISH has no DUP flag, and a poll writes no
//!   more than its room, except one PUBLISH alone into a drained link;
//! - a fault (anything but CONNACK, PUBACK of an id in flight, PINGRESP)
//!   leaves the client down, counted, and it reads nothing more from that
//!   connection;
//! - every message offered is queued, was sent at QoS 0, was acknowledged,
//!   or is counted as dropped.
#![no_main]

use libfuzzer_sys::fuzz_target;
use urmqtt_bridge::{Bounds, Client, Fault, Full, MAX_INFLIGHT, Message, Settings};
use urmqtt_mqtt::{Limits, Packet, QoS, decode};

struct Msg {
    topic: String,
    payload: Vec<u8>,
    expires: u64,
}

impl Message for Msg {
    fn topic(&self) -> &str {
        &self.topic
    }
    fn payload(&self) -> &[u8] {
        &self.payload
    }
    fn expired(&self, now_ms: u64) -> bool {
        self.expires != 0 && now_ms >= self.expires
    }
}

const BOUNDS: Bounds = Bounds {
    messages: 24,
    bytes: 6000,
};

/// What the client wrote, decoded by the broker's own decoder: a client's
/// packets as a server reads them.
fn written(out: &[u8]) -> Vec<Packet<'_>> {
    let mut rest = out;
    let mut v = Vec::new();
    while !rest.is_empty() {
        let (p, n) =
            decode(rest, &Limits::PROTOCOL_MAX).expect("the client wrote a malformed packet");
        v.push(p);
        rest = rest.get(n..).unwrap_or(&[]);
    }
    v
}

fuzz_target!(|data: &[u8]| {
    let [flags, keepalive, rest @ ..] = data else {
        return;
    };
    let prefix = match flags >> 2 & 3 {
        0 => "",
        1 => "up/",
        2 => "t/",
        _ => "a/long/prefix/of/several/levels/",
    };
    let mut c: Client<Msg> = Client::new(Settings {
        client_id: "fuzz".into(),
        username: (flags & 0x10 != 0).then(|| "user".into()),
        password: (flags & 0x30 == 0x30).then(|| b"secret".to_vec()),
        keepalive_s: u16::from(*keepalive).max(1),
        qos1: flags & 1 != 0,
        prefix: prefix.into(),
        bounds: BOUNDS,
        full: if flags & 2 != 0 {
            Full::DropNewest
        } else {
            Full::DropOldest
        },
    });
    let mut now = 0u64;
    let mut ids: Vec<u16> = Vec::new();
    let mut qos0_sent = 0u64;
    let mut faults = 0u64;
    let mut rest = rest;
    let fault = |c: &Client<Msg>, f: Fault, ids: &mut Vec<u16>, faults: &mut u64| {
        assert!(!c.is_up(), "up after {f:?}");
        assert_eq!(c.inflight(), 0, "in flight after {f:?}");
        ids.clear();
        *faults += 1;
    };
    while let [op, arg, tail @ ..] = rest {
        rest = tail;
        match op % 8 {
            // Bytes from the upstream, as they are.
            0 | 1 => {
                let n = usize::from(*arg % 24).min(rest.len());
                let (chunk, tail) = rest.split_at(n);
                rest = tail;
                if let Err(f) = c.input(chunk, now) {
                    fault(&c, f, &mut ids, &mut faults);
                }
            }
            // A new connection: the CONNECT goes out.
            2 => {
                let mut out = Vec::new();
                c.link_up(now, &mut out);
                let p = written(&out);
                assert!(
                    matches!(p.as_slice(), [Packet::Connect(k)] if k.clean_session && k.will.is_none())
                );
                assert!(!c.is_up());
                ids.clear();
            }
            // The connection is lost.
            3 => {
                c.link_down();
                assert!(!c.is_up());
                assert_eq!(c.inflight(), 0);
                ids.clear();
            }
            // A message to export.
            4 => {
                let (tl, pl) = (usize::from(*arg & 0x0f), usize::from(*arg >> 4) * 40);
                let topic = match *op >> 3 & 3 {
                    0 => format!("t/{}", "x".repeat(tl)),
                    1 => format!("up/{}", "y".repeat(tl)),
                    2 => "z".repeat(tl + 1),
                    _ => format!("a/long/prefix/of/several/levels/{tl}"),
                };
                let qos = match *op >> 5 & 3 {
                    0 => QoS::AtMostOnce,
                    1 => QoS::AtLeastOnce,
                    _ => QoS::ExactlyOnce,
                };
                c.push(
                    Msg {
                        topic,
                        payload: vec![0xa5; pl],
                        expires: if *op & 0x80 != 0 { now + 500 } else { 0 },
                    },
                    qos,
                    *arg & 1 != 0,
                );
            }
            // Time passes; there is room to write.
            5 | 6 => {
                now += u64::from(*arg) * 97;
                let (room, drained) = match *op >> 3 & 7 {
                    0 => (0, false),
                    1 => (0, true),
                    2 => (2, true),
                    3 => (64, false),
                    4 => (64, true),
                    5 => (700, false),
                    6 => (700, true),
                    _ => (16 * 1024, true),
                };
                let mut out = Vec::new();
                let r = c.poll(now, room, drained, &mut out);
                let p = written(&out);
                let mut publishes = 0;
                for k in &p {
                    match k {
                        Packet::Publish(k) => {
                            publishes += 1;
                            assert!(k.topic.starts_with(prefix), "{}", k.topic);
                            match k.packet_id {
                                // (An id that raw input acknowledged stays in
                                // `ids`: ids are not reused before 65535
                                // sends, more than one input can make.)
                                Some(id) => {
                                    assert!(id != 0);
                                    assert!(!ids.contains(&id), "id {id} twice in flight");
                                    ids.push(id);
                                }
                                None => {
                                    assert!(!k.dup, "DUP at QoS 0");
                                    qos0_sent += 1;
                                }
                            }
                        }
                        Packet::PingReq => {}
                        other => panic!("the client wrote {other:?}"),
                    }
                }
                assert!(
                    out.len() <= room || (drained && room > 0 && publishes == 1 && p.len() == 1),
                    "{} bytes into room {room}",
                    out.len()
                );
                if let Err(f) = r {
                    fault(&c, f, &mut ids, &mut faults);
                }
            }
            // A well-formed answer: CONNACK (accepted, or a return code), the
            // PUBACK of a packet in flight, PINGRESP.
            _ => {
                let bytes: Vec<u8> = match *arg % 8 {
                    0..=3 => vec![0x20, 0x02, 0x00, 0x00],
                    4 => vec![0x20, 0x02, 0x00, 1 + *arg / 8 % 5],
                    5 => vec![0xd0, 0x00],
                    _ => match ids.pop() {
                        Some(id) => vec![0x40, 0x02, (id >> 8) as u8, id as u8],
                        None => vec![0xd0, 0x00],
                    },
                };
                if let Err(f) = c.input(&bytes, now) {
                    fault(&c, f, &mut ids, &mut faults);
                }
            }
        }
        assert!(c.queued() <= BOUNDS.messages);
        assert!(c.queued_bytes() <= BOUNDS.bytes);
        assert!(c.inflight() <= MAX_INFLIGHT.min(c.queued()));
        let s = c.stats;
        assert_eq!(
            s.offered,
            c.queued() as u64
                + qos0_sent
                + s.acked
                + s.dropped_full
                + s.dropped_expired
                + s.dropped_loop
                + s.dropped_too_large
        );
        assert_eq!(s.refused + s.protocol_errors + s.timeouts, faults);
    }
});
