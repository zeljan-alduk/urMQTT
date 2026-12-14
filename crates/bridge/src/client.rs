//! The MQTT 3.1.1 client of the bridge: CONNECT, PUBLISH at QoS 0 and 1,
//! the keep-alive, and the reader of the upstream's three packets.

use alloc::string::String;
use alloc::vec::Vec;

use urmqtt_mqtt::{
    ConnAck, Connect, ConnectReturnCode, Error, Limits, PROTOCOL_LEVEL_3_1_1, Packet, QoS, decode,
    encode, encoded_len,
};

use crate::queue::{Bounds, Full, Message, Pushed, Queue};

/// QoS 1 messages written and not yet acknowledged, at most. The next one
/// waits (and the ones behind it, to keep the order).
pub const MAX_INFLIGHT: usize = 32;
/// From the CONNECT to the CONNACK, at most.
pub const CONNACK_TIMEOUT_MS: u64 = 10_000;
/// A PUBACK must come within two keep-alive intervals, but never sooner than
/// this.
pub const MIN_ACK_TIMEOUT_MS: u64 = 20_000;
/// The longest packet a 3.1.1 server may send to a client that subscribed
/// to nothing: CONNACK and PUBACK are four bytes, PINGRESP two.
pub const UPSTREAM_MAX_PACKET: usize = 4;

/// The decoder's bounds for the upstream: a packet declared longer than
/// [`UPSTREAM_MAX_PACKET`] is refused from its fixed header, before a byte
/// of its body is waited for.
const UPSTREAM: Limits = Limits {
    max_packet_size: UPSTREAM_MAX_PACKET as u32,
    max_topic_len: 0,
    max_topic_levels: 0,
    max_client_id_len: 0,
    max_topics_per_packet: 0,
};

/// What the configuration says about the upstream session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub client_id: String,
    pub username: Option<String>,
    pub password: Option<Vec<u8>>,
    /// Keep alive, seconds (1..=65535).
    pub keepalive_s: u16,
    /// Send at QoS 1 what was published at QoS 1 or 2; false: everything
    /// at QoS 0.
    pub qos1: bool,
    /// Put before every topic; empty: none. A message whose topic already
    /// starts with it is not exported (the loop guard).
    pub prefix: String,
    pub bounds: Bounds,
    pub full: Full,
}

/// Why the connection to the upstream must end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// CONNACK with this return code (1 to 5).
    Refused(u8),
    /// The upstream sent what a 3.1.1 server may not send to this client.
    Protocol(&'static str),
    /// The upstream did not answer in time.
    Timeout(&'static str),
}

/// Counters since boot (they only grow).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// Messages handed to [`Client::push`].
    pub offered: u64,
    /// PUBLISH packets written (resends included).
    pub sent: u64,
    /// ... of them, QoS 1 packets written again with DUP.
    pub resent: u64,
    /// PUBACKs that completed a QoS 1 message.
    pub acked: u64,
    /// Dropped: the queue was full.
    pub dropped_full: u64,
    /// Dropped: the message expired while it waited.
    pub dropped_expired: u64,
    /// Dropped: its topic already starts with the bridge's prefix.
    pub dropped_loop: u64,
    /// Dropped: larger than the queue's byte bound, or its topic with the
    /// prefix is longer than MQTT allows.
    pub dropped_too_large: u64,
    /// CONNACKs that accepted the session.
    pub sessions: u64,
    /// CONNACKs that refused it.
    pub refused: u64,
    /// Faults of the kind [`Fault::Protocol`].
    pub protocol_errors: u64,
    /// Faults of the kind [`Fault::Timeout`].
    pub timeouts: u64,
    /// PINGREQs written.
    pub pings: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// No connection.
    Down,
    /// CONNECT written at `since`; nothing else until the CONNACK.
    Connecting {
        since: u64,
    },
    Up,
}

pub struct Client<M> {
    set: Settings,
    queue: Queue<M>,
    state: State,
    /// An unfinished packet from the upstream.
    rx: [u8; UPSTREAM_MAX_PACKET],
    rx_len: usize,
    /// How many bytes the unfinished packet needs before the next decode.
    rx_need: usize,
    last_tx_ms: u64,
    last_rx_ms: u64,
    last_ping_ms: u64,
    next_id: u16,
    pub stats: Stats,
}

fn varint(mut v: usize, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v > 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            return;
        }
    }
}

const fn varint_len(v: usize) -> usize {
    match v {
        0..=127 => 1,
        128..=16_383 => 2,
        16_384..=2_097_151 => 3,
        _ => 4,
    }
}

impl<M: Message> Client<M> {
    pub fn new(set: Settings) -> Self {
        let queue = Queue::new(set.bounds, set.full);
        Self {
            set,
            queue,
            state: State::Down,
            rx: [0; UPSTREAM_MAX_PACKET],
            rx_len: 0,
            rx_need: 2,
            last_tx_ms: 0,
            last_rx_ms: 0,
            last_ping_ms: 0,
            next_id: 0,
            stats: Stats::default(),
        }
    }

    /// The upstream accepted the session and it has not ended.
    pub fn is_up(&self) -> bool {
        self.state == State::Up
    }

    /// Messages queued (waiting and in flight).
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// Their bytes, as the byte bound counts them.
    pub fn queued_bytes(&self) -> usize {
        self.queue.bytes()
    }

    /// QoS 1 messages written and not yet acknowledged.
    pub fn inflight(&self) -> usize {
        self.queue.inflight()
    }

    pub fn bounds(&self) -> Bounds {
        self.queue.bounds()
    }

    fn keepalive_ms(&self) -> u64 {
        u64::from(self.set.keepalive_s.max(1)) * 1000
    }

    fn ack_timeout_ms(&self) -> u64 {
        (2 * self.keepalive_ms()).max(MIN_ACK_TIMEOUT_MS)
    }

    /// Bytes of the PUBLISH for `topic` and `payload` on the wire.
    fn publish_len(&self, topic: &str, payload: &[u8], qos1: bool) -> usize {
        let body =
            2 + self.set.prefix.len() + topic.len() + if qos1 { 2 } else { 0 } + payload.len();
        1 + varint_len(body) + body
    }

    /// One message for the upstream, published here at `qos` with `retain`.
    /// It is queued, or dropped and counted.
    pub fn push(&mut self, msg: M, qos: QoS, retain: bool) {
        self.stats.offered += 1;
        // The loop guard: with a prefix, what the upstream holds under it
        // came from here; if it finds its way back it is not sent again.
        if !self.set.prefix.is_empty() && msg.topic().starts_with(self.set.prefix.as_str()) {
            self.stats.dropped_loop += 1;
            return;
        }
        if self.set.prefix.len() + msg.topic().len() > usize::from(u16::MAX)
            || self.publish_len(msg.topic(), msg.payload(), true)
                > urmqtt_mqtt::MAX_REMAINING_LENGTH as usize
        {
            self.stats.dropped_too_large += 1;
            return;
        }
        let qos1 = self.set.qos1 && qos != QoS::AtMostOnce;
        match self.queue.push(msg, qos1, retain) {
            Pushed::Queued { evicted } => self.stats.dropped_full += evicted as u64,
            Pushed::Refused => self.stats.dropped_full += 1,
            Pushed::TooLarge => self.stats.dropped_too_large += 1,
        }
    }

    /// The connection is established (TLS done): the CONNECT is appended to
    /// `out`. Nothing else is written until the CONNACK.
    pub fn link_up(&mut self, now_ms: u64, out: &mut Vec<u8>) {
        self.queue.requeue_inflight();
        let p = Packet::Connect(Connect {
            protocol_level: PROTOCOL_LEVEL_3_1_1,
            // The bridge subscribes to nothing and keeps its own queue: the
            // upstream has no session state worth keeping for it.
            clean_session: true,
            keep_alive: self.set.keepalive_s.max(1),
            client_id: &self.set.client_id,
            will: None,
            username: self.set.username.as_deref(),
            password: self.set.password.as_deref(),
        });
        let at = out.len();
        out.resize(at + encoded_len(&p), 0);
        let written = out
            .get_mut(at..)
            .and_then(|buf| encode(&p, buf).ok())
            .unwrap_or(0);
        out.truncate(at + written);
        self.state = State::Connecting { since: now_ms };
        self.rx_len = 0;
        self.rx_need = 2;
        self.last_tx_ms = now_ms;
        self.last_rx_ms = now_ms;
        self.last_ping_ms = now_ms;
    }

    /// The connection is gone. What was in flight is written again on the
    /// next one, first and with DUP.
    pub fn link_down(&mut self) {
        self.state = State::Down;
        self.rx_len = 0;
        self.rx_need = 2;
        self.queue.requeue_inflight();
    }

    fn fault(&mut self, f: Fault) -> Fault {
        match f {
            Fault::Refused(_) => self.stats.refused += 1,
            Fault::Protocol(_) => self.stats.protocol_errors += 1,
            Fault::Timeout(_) => self.stats.timeouts += 1,
        }
        self.link_down();
        f
    }

    fn packet(&mut self, p: Packet<'_>) -> Result<(), Fault> {
        match (self.state, p) {
            (State::Connecting { .. }, Packet::ConnAck(ConnAck { code, .. }))
                if code != ConnectReturnCode::Accepted =>
            {
                Err(Fault::Refused(code as u8))
            }
            // [MQTT-3.2.2-1]: a clean session has no stored state.
            (
                State::Connecting { .. },
                Packet::ConnAck(ConnAck {
                    session_present: true,
                    ..
                }),
            ) => Err(Fault::Protocol(
                "CONNACK says a session is present, for a clean session",
            )),
            (State::Connecting { .. }, Packet::ConnAck(_)) => {
                self.state = State::Up;
                self.stats.sessions += 1;
                Ok(())
            }
            (State::Connecting { .. }, _) => {
                Err(Fault::Protocol("a packet other than CONNACK came first"))
            }
            (State::Up, Packet::PubAck(id)) => {
                if self.queue.ack(id) {
                    self.stats.acked += 1;
                    Ok(())
                } else {
                    Err(Fault::Protocol(
                        "PUBACK for a packet id that is not in flight",
                    ))
                }
            }
            (State::Up, Packet::PingResp) => Ok(()),
            (State::Up, Packet::ConnAck(_)) => Err(Fault::Protocol("a second CONNACK")),
            // The bridge subscribed to nothing and sent no QoS 2 message:
            // no other packet has a reason.
            (State::Up, _) => Err(Fault::Protocol("a packet the bridge never asked for")),
            (State::Down, _) => Ok(()),
        }
    }

    /// Bytes from the upstream. An error ends the connection: the caller
    /// closes it (the client has already taken note, as after
    /// [`Client::link_down`]).
    pub fn input(&mut self, mut data: &[u8], now_ms: u64) -> Result<(), Fault> {
        if self.state == State::Down {
            return Ok(());
        }
        if !data.is_empty() {
            self.last_rx_ms = now_ms;
        }
        loop {
            while self.rx_len < self.rx_need {
                let Some((&b, rest)) = data.split_first() else {
                    return Ok(());
                };
                if let Some(slot) = self.rx.get_mut(self.rx_len) {
                    *slot = b;
                }
                self.rx_len += 1;
                data = rest;
            }
            let buf = self.rx;
            let have = buf.get(..self.rx_len).unwrap_or(&[]);
            match decode(have, &UPSTREAM) {
                Ok((p, _)) => {
                    self.rx_len = 0;
                    self.rx_need = 2;
                    if let Err(f) = self.packet(p) {
                        return Err(self.fault(f));
                    }
                    if self.state == State::Down {
                        return Ok(());
                    }
                }
                Err(Error::Incomplete(n)) if n > self.rx_len && n <= UPSTREAM_MAX_PACKET => {
                    self.rx_need = n;
                }
                Err(Error::PacketTooLarge) => {
                    return Err(self.fault(Fault::Protocol(
                        "a packet longer than a CONNACK, PUBACK or PINGRESP",
                    )));
                }
                Err(_) => {
                    return Err(self.fault(Fault::Protocol("a malformed packet")));
                }
            }
        }
    }

    /// The next packet id: 1 to 65535, never one that is in flight.
    fn take_id(&mut self) -> u16 {
        loop {
            self.next_id = if self.next_id == u16::MAX {
                1
            } else {
                self.next_id + 1
            };
            if !self.queue.id_in_flight(self.next_id) {
                return self.next_id;
            }
        }
    }

    /// Time passes and the connection has `room` bytes for plaintext
    /// (`drained`: nothing of ours waits in it at all). Appends to `out`
    /// what to write: at most `room` bytes, except that one PUBLISH larger
    /// than `room` goes alone into a drained connection. An error ends the
    /// connection, as in [`Client::input`].
    pub fn poll(
        &mut self,
        now_ms: u64,
        room: usize,
        drained: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), Fault> {
        match self.state {
            State::Down => return Ok(()),
            State::Connecting { since } => {
                return if now_ms.saturating_sub(since) >= CONNACK_TIMEOUT_MS {
                    Err(self.fault(Fault::Timeout("no CONNACK")))
                } else {
                    Ok(())
                };
            }
            State::Up => {}
        }
        let ka = self.keepalive_ms();
        if now_ms.saturating_sub(self.last_rx_ms) >= 2 * ka {
            return Err(self.fault(Fault::Timeout(
                "nothing from the upstream for two keep-alive intervals",
            )));
        }
        if let Some(t) = self.queue.oldest_sent_ms()
            && now_ms.saturating_sub(t) >= self.ack_timeout_ms()
        {
            return Err(self.fault(Fault::Timeout("no PUBACK")));
        }
        let start = out.len();
        // The keep-alive: a PINGREQ when nothing was written for an
        // interval [MQTT-3.1.2-23], and also when nothing was received for
        // one, so that a silent upstream is noticed while QoS 0 flows.
        let idle_tx = now_ms.saturating_sub(self.last_tx_ms) >= ka;
        let idle_rx = now_ms.saturating_sub(self.last_rx_ms) >= ka;
        if (idle_tx || idle_rx) && now_ms.saturating_sub(self.last_ping_ms) >= ka && room >= 2 {
            out.extend_from_slice(&[0xc0, 0x00]);
            self.last_ping_ms = now_ms;
            self.last_tx_ms = now_ms;
            self.stats.pings += 1;
        }
        loop {
            let Some(e) = self.queue.next() else { break };
            if e.msg.expired(now_ms) {
                self.queue.remove_next();
                self.stats.dropped_expired += 1;
                continue;
            }
            if e.qos1 && self.queue.inflight() >= MAX_INFLIGHT {
                break;
            }
            let (qos1, retain, dup) = (e.qos1, e.retain, e.dup);
            let len = self.publish_len(e.msg.topic(), e.msg.payload(), qos1);
            let used = out.len() - start;
            if used + len > room && !(used == 0 && drained && room > 0) {
                break;
            }
            let id = if qos1 { self.take_id() } else { 0 };
            // Borrowed again: `take_id` needed the queue.
            let Some(e) = self.queue.next() else { break };
            let (topic, payload) = (e.msg.topic(), e.msg.payload());
            out.push(
                0x30 | (u8::from(qos1 && dup) << 3) | (u8::from(qos1) << 1) | u8::from(retain),
            );
            let tlen = self.set.prefix.len() + topic.len();
            varint(2 + tlen + if qos1 { 2 } else { 0 } + payload.len(), out);
            out.extend_from_slice(&(tlen as u16).to_be_bytes());
            out.extend_from_slice(self.set.prefix.as_bytes());
            out.extend_from_slice(topic.as_bytes());
            if qos1 {
                out.extend_from_slice(&id.to_be_bytes());
            }
            out.extend_from_slice(payload);
            self.stats.sent += 1;
            if qos1 {
                if self.queue.mark_sent(id, now_ms) {
                    self.stats.resent += 1;
                }
            } else {
                self.queue.remove_next();
            }
            self.last_tx_ms = now_ms;
        }
        Ok(())
    }
}
