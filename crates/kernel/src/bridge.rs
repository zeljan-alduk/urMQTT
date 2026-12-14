//! The export bridge (NEXT-8, ADR-430 to ADR-434): with `bridge.upstream`
//! set, the messages clients publish on the topics of `bridge.topics` are
//! forwarded to one upstream MQTT broker over TLS 1.3. Off by default.
//!
//! Export only: the bridge subscribes to nothing upstream, and anything the
//! upstream sends besides CONNACK, PUBACK and PINGRESP ends the connection
//! (`urmqtt_bridge`, the MQTT 3.1.1 client without I/O, decides that; this
//! file owns the connection and the counters).
//!
//! The pieces:
//!
//! - every broker shard taps what it routes (`urmqtt_broker::BridgeTap`) and
//!   hands the taken messages to core 0 ([`offer`] says whether one more may
//!   travel there: what is on its way between two cores is bounded in bytes
//!   by the queue's own bound);
//! - core 0, which owns every outbound connection (ADR-315), runs
//!   [`Bridge`]: a [`TlsLink`] with the reconnect backoff of
//!   `urmqtt_tcp::dial`, optionally with a client certificate (mutual TLS),
//!   and the client with its queue of `bridge.queue_messages` messages and
//!   `bridge.queue_kb` KiB;
//! - the counters are statics, read by `$SYS/broker/bridge/...` and the
//!   Prometheus endpoint from any core ([`sys`]).
//!
//! What a stalled or absent upstream costs: the queue's bounds, the same
//! number of bytes once more for what travels between the cores, the link's
//! 64 KiB of ciphertext and TCP's send queue. Past the bounds messages are
//! dropped and counted, never kept.
//!
//! Delivery: QoS 1 messages are sent again (DUP) after a reconnect until the
//! upstream acknowledges them, so the upstream may see one twice; QoS 0
//! messages written into a connection that then breaks are lost. The queue
//! lives in memory: a reboot loses what waited in it.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use alloc::string::String;
use alloc::vec::Vec;

use urmqtt_bridge::{Bounds, Client, ENTRY_OVERHEAD, Fault, Full, Message, Settings};
use urmqtt_broker::sys::BridgeSys;
use urmqtt_broker::{BridgeTap, BridgeTapStats, Msg};
use urmqtt_config::CONFIG;
use urmqtt_log::{error, info, warn};
use urmqtt_mqtt::QoS;
use urmqtt_net::iface::Iface;
use urmqtt_tcp::{CloseReason, ConnId, Endpoint, TcpStack};

use crate::outbound::TlsLink;

/// The configuration asks for the bridge and the kernel can use it
/// ([`init`]).
static ENABLED: AtomicBool = AtomicBool::new(false);

// Counters for `$SYS` and the metrics. Relaxed everywhere: statistics.
// Written by core 0 after every poll:
static CONNECTED: AtomicU64 = AtomicU64::new(0);
static ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static SESSIONS: AtomicU64 = AtomicU64::new(0);
static FAILURES: AtomicU64 = AtomicU64::new(0);
static REFUSED: AtomicU64 = AtomicU64::new(0);
static PROTOCOL_ERRORS: AtomicU64 = AtomicU64::new(0);
static TIMEOUTS: AtomicU64 = AtomicU64::new(0);
static SENT: AtomicU64 = AtomicU64::new(0);
static ACKED: AtomicU64 = AtomicU64::new(0);
static RESENT: AtomicU64 = AtomicU64::new(0);
static DROP_FULL: AtomicU64 = AtomicU64::new(0);
static DROP_EXPIRED: AtomicU64 = AtomicU64::new(0);
static DROP_LOOP_QUEUE: AtomicU64 = AtomicU64::new(0);
static DROP_TOO_LARGE: AtomicU64 = AtomicU64::new(0);
static QUEUE_MESSAGES: AtomicU64 = AtomicU64::new(0);
static QUEUE_BYTES: AtomicU64 = AtomicU64::new(0);
static INFLIGHT: AtomicU64 = AtomicU64::new(0);
static BYTES_SENT: AtomicU64 = AtomicU64::new(0);
// Added to by every shard's core:
static MATCHED: AtomicU64 = AtomicU64::new(0);
static DROP_LOOP_PREFIX: AtomicU64 = AtomicU64::new(0);
static DROP_LOOP_IDENTITY: AtomicU64 = AtomicU64::new(0);
static DROP_CORE_BEHIND: AtomicU64 = AtomicU64::new(0);
/// Bytes of the messages that travel from a shard's core to core 0 now.
static TRANSIT_BYTES: AtomicU64 = AtomicU64::new(0);

/// How often the dropped messages are reported in the log, at most.
const DROP_REPORT_MS: u64 = 60_000;

/// The queue's bounds, from the configuration.
fn bounds() -> Bounds {
    let g = &CONFIG.bridge;
    Bounds {
        messages: g.queue_messages as usize,
        bytes: g.queue_kb as usize * 1024,
    }
}

/// The bridge runs ([`init`] found a configuration it can use).
pub fn enabled() -> bool {
    // Relaxed: set once on the boot CPU before the other cores start.
    ENABLED.load(Ordering::Relaxed)
}

/// What the broker shards tap for the bridge: the configuration's filters
/// and loop guards while the bridge runs, nothing otherwise.
pub fn tap() -> BridgeTap {
    if !enabled() {
        return BridgeTap::OFF;
    }
    let g = &CONFIG.bridge;
    BridgeTap {
        filters: g.topics,
        ignore_from: g.ignore_from,
        prefix: g.prefix,
    }
}

fn endpoint() -> Option<Endpoint> {
    let dst = CONFIG.bridge.upstream?;
    Some(Endpoint {
        addr: urmqtt_tcp::Addr::v4(dst.addr),
        port: dst.port,
    })
}

fn link(now_ms: u64) -> Option<Result<TlsLink, &'static str>> {
    let g = &CONFIG.bridge;
    let ep = endpoint()?;
    let cert = (!g.cert.is_empty()).then_some((g.cert, g.key.0));
    Some(TlsLink::with_client_cert(
        "bridge", ep, g.name, g.ca, cert, now_ms,
    ))
}

/// Boot CPU, before the broker shards are made: decides whether the bridge
/// runs. A configuration the kernel cannot use (anchors or a client
/// certificate that do not parse, a key that is not the certificate's) is
/// said and leaves the bridge off: the broker serves without it, and the
/// shards tap nothing.
pub fn init() {
    let g = &CONFIG.bridge;
    let Some(dst) = g.upstream else {
        return;
    };
    match link(0) {
        Some(Ok(_)) => {
            ENABLED.store(true, Ordering::Relaxed);
            info!(
                "bridge: exporting messages on {:?} to the MQTT broker at {}.{}.{}.{}:{} over TLS 1.3 (certificate name {}, {} trust anchor file(s), client id {:?}, {}, {}, QoS up to {}, topic prefix {:?}, queue {} message(s) / {} KiB, {} when full); export only, nothing is subscribed upstream",
                g.topics,
                dst.addr[0],
                dst.addr[1],
                dst.addr[2],
                dst.addr[3],
                dst.port,
                if g.name.is_empty() {
                    "the address"
                } else {
                    g.name
                },
                g.ca.len(),
                g.client_id,
                match (g.username.is_empty(), g.password.0.is_empty()) {
                    (true, _) => "no user name",
                    (false, true) => "a user name without a password",
                    (false, false) => "a user name and a password",
                },
                if g.cert.is_empty() {
                    "no client certificate"
                } else {
                    "a client certificate"
                },
                g.qos.min(1),
                g.prefix,
                g.queue_messages,
                g.queue_kb,
                if g.drop_newest {
                    "the new message is dropped"
                } else {
                    "the oldest waiting message is dropped"
                },
            );
        }
        Some(Err(m)) => error!("bridge: the export bridge is OFF: {m}"),
        None => {}
    }
}

/// A message as the bridge's queue holds it: the broker's shared message.
pub struct Queued(Msg);

impl Message for Queued {
    fn topic(&self) -> &str {
        &self.0.topic
    }

    fn payload(&self) -> &[u8] {
        &self.0.payload
    }

    fn cost(&self) -> usize {
        held(&self.0)
    }

    fn expired(&self, now_ms: u64) -> bool {
        self.0.expired(now_ms)
    }
}

/// The heap bytes a message holds (its MQTT 5.0 properties are not sent to
/// a 3.1.1 upstream, but they are held with it).
fn held(m: &Msg) -> usize {
    m.topic.len() + m.payload.len() + m.props().len()
}

/// A shard's core adds what its broker's tap counted.
pub fn count_tap(s: &BridgeTapStats) {
    if s.matched > 0 {
        MATCHED.fetch_add(s.matched, Ordering::Relaxed);
    }
    if s.loop_identity > 0 {
        DROP_LOOP_IDENTITY.fetch_add(s.loop_identity, Ordering::Relaxed);
    }
    if s.loop_prefix > 0 {
        DROP_LOOP_PREFIX.fetch_add(s.loop_prefix, Ordering::Relaxed);
    }
    if s.tap_full > 0 {
        DROP_CORE_BEHIND.fetch_add(s.tap_full, Ordering::Relaxed);
    }
}

/// A message taken on another core than core 0 could not be handed over
/// (core 0 is behind): dropped, counted.
pub fn count_core_behind() {
    DROP_CORE_BEHIND.fetch_add(1, Ordering::Relaxed);
}

/// A shard's core asks whether `msg` may travel to core 0: yes while what
/// travels stays within the queue's byte bound (so the cores between them
/// never hold more than the queue may). Yes must be followed by the send;
/// core 0 calls [`arrived`] for it.
pub fn offer(msg: &Msg) -> bool {
    let cost = (held(msg) + ENTRY_OVERHEAD) as u64;
    let limit = bounds().bytes as u64;
    // Relaxed: a bound on statistics-like state; two cores racing may pass
    // it by one message each, which the message size limit bounds.
    if TRANSIT_BYTES.load(Ordering::Relaxed) + cost > limit {
        return false;
    }
    TRANSIT_BYTES.fetch_add(cost, Ordering::Relaxed);
    true
}

/// Core 0 received a message a shard's core [`offer`]ed.
pub fn arrived(msg: &Msg) {
    let cost = (held(msg) + ENTRY_OVERHEAD) as u64;
    // Relaxed: see `offer`. Saturating: never wraps below zero.
    let _ = TRANSIT_BYTES.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        Some(v.saturating_sub(cost))
    });
}

/// What `$SYS/broker/bridge/...` and the metrics report.
pub fn sys() -> BridgeSys {
    if !enabled() {
        return BridgeSys::default();
    }
    let v = |a: &AtomicU64| a.load(Ordering::Relaxed);
    let b = bounds();
    BridgeSys {
        enabled: true,
        connected: v(&CONNECTED) != 0,
        attempts: v(&ATTEMPTS),
        sessions: v(&SESSIONS),
        failures: v(&FAILURES),
        refused: v(&REFUSED),
        protocol_errors: v(&PROTOCOL_ERRORS),
        timeouts: v(&TIMEOUTS),
        matched: v(&MATCHED),
        sent: v(&SENT),
        acked: v(&ACKED),
        resent: v(&RESENT),
        // In the order of `urmqtt_broker::sys::BRIDGE_DROPS`.
        dropped: [
            v(&DROP_FULL),
            v(&DROP_EXPIRED),
            v(&DROP_LOOP_PREFIX) + v(&DROP_LOOP_QUEUE),
            v(&DROP_LOOP_IDENTITY),
            v(&DROP_TOO_LARGE),
            v(&DROP_CORE_BEHIND),
        ],
        queue_messages: v(&QUEUE_MESSAGES),
        queue_bytes: v(&QUEUE_BYTES),
        inflight: v(&INFLIGHT),
        limit_messages: b.messages as u64,
        limit_bytes: b.bytes as u64,
        bytes_sent: v(&BYTES_SENT),
    }
}

/// CONNACK return codes 1 to 5 (MQTT 3.1.1 §3.2.2.3).
fn connack_text(code: u8) -> &'static str {
    match code {
        1 => "unacceptable protocol version",
        2 => "client identifier rejected",
        3 => "server unavailable",
        4 => "bad user name or password",
        5 => "not authorized",
        _ => "a reserved return code",
    }
}

pub struct Bridge {
    link: TlsLink,
    client: Client<Queued>,
    /// The CONNECT of the link's current connection was written.
    linked: bool,
    out: Vec<u8>,
    bytes_sent: u64,
    /// Faults this file finds itself (data before the CONNECT).
    early_data: u64,
    sessions_seen: u64,
    reported_drops: u64,
    last_drop_report: u64,
}

impl Bridge {
    /// Core 0: the bridge, if [`init`] found it usable.
    pub fn from_config(now_ms: u64) -> Option<Self> {
        if !enabled() {
            return None;
        }
        let g = &CONFIG.bridge;
        let link = match link(now_ms)? {
            Ok(l) => l,
            Err(m) => {
                // `init` made the same link: this cannot differ.
                error!("bridge: the export bridge is OFF: {m}");
                return None;
            }
        };
        let set = Settings {
            client_id: String::from(g.client_id),
            username: (!g.username.is_empty()).then(|| String::from(g.username)),
            password: (!g.password.0.is_empty()).then(|| g.password.0.to_vec()),
            keepalive_s: u16::try_from(g.keepalive_s).unwrap_or(u16::MAX),
            qos1: g.qos >= 1,
            prefix: String::from(g.prefix),
            bounds: bounds(),
            full: if g.drop_newest {
                Full::DropNewest
            } else {
                Full::DropOldest
            },
        };
        Some(Self {
            link,
            client: Client::new(set),
            linked: false,
            out: Vec::new(),
            bytes_sent: 0,
            early_data: 0,
            sessions_seen: 0,
            reported_drops: 0,
            last_drop_report: now_ms,
        })
    }

    pub fn owns(&self, c: ConnId) -> bool {
        self.link.owns(c)
    }

    /// One message a shard took for the upstream: queued, or dropped and
    /// counted.
    pub fn push(&mut self, msg: Msg, qos: QoS, retain: bool) {
        self.client.push(Queued(msg), qos, retain);
    }

    /// The upstream broke the protocol, refused the session or did not
    /// answer: said, and the connection ends (the link's backoff decides
    /// when the next one starts).
    fn fault(&mut self, f: Fault) {
        self.linked = false;
        let why = match f {
            Fault::Refused(code) => alloc::format!(
                "the upstream refused the session: CONNACK return code {code} ({})",
                connack_text(code)
            ),
            Fault::Protocol(what) => {
                alloc::format!("the upstream broke the protocol for an export bridge: {what}")
            }
            Fault::Timeout(what) => alloc::format!("the upstream did not answer: {what}"),
        };
        self.link.abort(why);
    }

    /// Core 0's loop: the link, the session's start and end, the deadlines,
    /// and as many queued messages as the link has room for.
    pub fn poll(
        &mut self,
        now_ms: u64,
        iface: &mut Iface,
        tcp: &mut TcpStack,
        reserved: &impl Fn(u16) -> bool,
        emit: &mut impl FnMut(&[u8]),
    ) {
        self.link.poll(now_ms, iface, tcp, reserved, emit);
        let up = self.link.is_up();
        if !up && self.linked {
            self.linked = false;
            self.client.link_down();
        }
        if up && !self.linked {
            self.linked = true;
            self.out.clear();
            self.client.link_up(now_ms, &mut self.out);
            let out = core::mem::take(&mut self.out);
            if self.link.write(&out) {
                self.bytes_sent += out.len() as u64;
            }
            self.out = out;
        }
        if up {
            self.out.clear();
            let (room, drained) = (self.link.room(tcp), self.link.drained(tcp));
            match self.client.poll(now_ms, room, drained, &mut self.out) {
                Ok(()) => {
                    if !self.out.is_empty() {
                        let out = core::mem::take(&mut self.out);
                        // False only if the link broke in between: the next
                        // pass sees it down, QoS 1 messages are sent again.
                        if self.link.write(&out) {
                            self.bytes_sent += out.len() as u64;
                        }
                        self.out = out;
                    }
                }
                Err(f) => self.fault(f),
            }
            // The ciphertext goes to the stack now, not at the next pass
            // (and a fault ends the connection now).
            self.link.poll(now_ms, iface, tcp, reserved, emit);
        }
        if self.out.capacity() > 256 * 1024 {
            // One large message went out: its buffer is not kept.
            self.out = Vec::new();
        }
        self.publish(now_ms);
    }

    /// The counters for `$SYS`, the session and drop lines of the log.
    fn publish(&mut self, now_ms: u64) {
        let s = self.client.stats;
        let l = self.link.stats();
        let set = |a: &AtomicU64, v: u64| a.store(v, Ordering::Relaxed);
        set(&CONNECTED, u64::from(self.client.is_up()));
        set(&ATTEMPTS, l.attempts);
        set(&FAILURES, l.failures);
        set(&SESSIONS, s.sessions);
        set(&REFUSED, s.refused);
        set(&PROTOCOL_ERRORS, s.protocol_errors + self.early_data);
        set(&TIMEOUTS, s.timeouts);
        set(&SENT, s.sent - s.resent);
        set(&RESENT, s.resent);
        set(&ACKED, s.acked);
        set(&DROP_FULL, s.dropped_full);
        set(&DROP_EXPIRED, s.dropped_expired);
        set(&DROP_LOOP_QUEUE, s.dropped_loop);
        set(&DROP_TOO_LARGE, s.dropped_too_large);
        set(&QUEUE_MESSAGES, self.client.queued() as u64);
        set(&QUEUE_BYTES, self.client.queued_bytes() as u64);
        set(&INFLIGHT, self.client.inflight() as u64);
        set(&BYTES_SENT, self.bytes_sent);
        let drops = s.dropped_full
            + s.dropped_expired
            + s.dropped_too_large
            + DROP_CORE_BEHIND.load(Ordering::Relaxed);
        if drops > self.reported_drops
            && now_ms.saturating_sub(self.last_drop_report) >= DROP_REPORT_MS
        {
            let b = self.client.bounds();
            warn!(
                "bridge: {} message(s) dropped since the last report (queue of {} message(s) / {} KiB full, expired while waiting, too large, or core 0 behind); {} queued, upstream {}",
                drops - self.reported_drops,
                b.messages,
                b.bytes / 1024,
                self.client.queued(),
                if self.client.is_up() {
                    "connected"
                } else {
                    "not connected"
                }
            );
            self.reported_drops = drops;
            self.last_drop_report = now_ms;
        }
    }

    pub fn on_connected(&mut self, c: ConnId) {
        self.link.on_connected(c);
    }

    /// Bytes from the upstream: the TLS handshake, then the three packets a
    /// bridge may get.
    pub fn on_data(&mut self, c: ConnId, data: &[u8], now_ms: u64) {
        self.link.on_data(c, data, now_ms);
        let rx = self.link.take_received();
        if rx.is_empty() {
            return;
        }
        if !self.linked {
            // Application data before our CONNECT: no MQTT server does that.
            self.early_data += 1;
            self.link.abort(String::from(
                "the upstream sent data before the bridge's CONNECT",
            ));
            return;
        }
        let r = self.client.input(&rx, now_ms);
        if self.client.stats.sessions > self.sessions_seen {
            self.sessions_seen = self.client.stats.sessions;
            info!(
                "bridge: the upstream accepted the session (client id {:?}); {} message(s) queued",
                CONFIG.bridge.client_id,
                self.client.queued()
            );
        }
        if let Err(f) = r {
            self.fault(f);
        }
    }

    pub fn on_peer_closed(&mut self, c: ConnId) {
        self.link.on_peer_closed(c);
    }

    pub fn on_closed(&mut self, c: ConnId, why: CloseReason, now_ms: u64) {
        self.link.on_closed(c, why, now_ms);
    }
}
