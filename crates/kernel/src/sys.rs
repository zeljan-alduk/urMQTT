//! Remote operation over MQTT (O1, O2, ADR-060): the numbers behind
//! `$SYS/broker/...`, the console and its fixed command set.
//!
//! Every data core runs this for its own broker shard, on its own timer, and
//! publishes into that shard only: a subscriber meets the copy of the shard
//! its session lives on. Nothing crosses cores but relaxed counters, which
//! the shards and the DB core write for themselves and everybody reads.
//!
//! The command set is closed (`urmqtt_broker::sys::parse`): `help`,
//! `status`, `log level <lvl>` and `reboot`. There is no shell and nothing
//! that runs operator-supplied code; every command, accepted or refused, is
//! audit-logged, and the rate is limited.

use alloc::string::String;
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use urmqtt_broker::sys::{self, Command, Info, Level, Limiter, NetQueueSys, Refused};
use urmqtt_broker::{Broker, SysKind, SysRequest};
use urmqtt_config::LogLevel;
use urmqtt_log::{debug, warn};
use urmqtt_virtio::net::MAX_PAIRS;

use crate::dataplane;
use crate::smp::MAX_CPUS;

/// `$SYS/broker/...` is refreshed this often.
pub const REFRESH_MS: u64 = 10_000;
/// A shard publishes its own counters this often.
const STATS_MS: u64 = 1_000;
/// Console lines one shard publishes per loop pass; the rest follows on the
/// next one, so a log flood never holds the data plane.
const LINES_PER_PASS: usize = 16;
/// The console accepts a burst of commands, then one every two seconds.
const BURST: u32 = 5;
const PERIOD_MS: u64 = 2_000;
/// How long a `reboot` waits, so that its reply leaves the machine.
const REBOOT_DELAY_MS: u64 = 1_000;

/// A `reboot` was asked for (ADR-275): every shard tells its MQTT 5.0
/// clients DISCONNECT 0x8B (Server shutting down) within the delay, so they
/// see why the connection ends.
static STOPPING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// What one shard reports about itself.
pub struct Shard {
    online: AtomicU64,
    sessions: AtomicU64,
    subscriptions: AtomicU64,
    retained: AtomicU64,
    published: AtomicU64,
    delivered: AtomicU64,
    dropped_backpressure: AtomicU64,
    dropped_offline: AtomicU64,
    dropped_queue_full: AtomicU64,
    dropped_rate: AtomicU64,
    qos2_received: AtomicU64,
    qos2_duplicates: AtomicU64,
    qos2_completed: AtomicU64,
    qos2_inbound_full: AtomicU64,
    /// Publisher back-pressure (ADR-269): pauses, ms paused, ran out, held now.
    bp_paused: AtomicU64,
    bp_paused_ms: AtomicU64,
    bp_timeouts: AtomicU64,
    bp_holding: AtomicU64,
}

impl Shard {
    const fn new() -> Self {
        Self {
            online: AtomicU64::new(0),
            sessions: AtomicU64::new(0),
            subscriptions: AtomicU64::new(0),
            retained: AtomicU64::new(0),
            published: AtomicU64::new(0),
            delivered: AtomicU64::new(0),
            dropped_backpressure: AtomicU64::new(0),
            dropped_offline: AtomicU64::new(0),
            dropped_queue_full: AtomicU64::new(0),
            dropped_rate: AtomicU64::new(0),
            qos2_received: AtomicU64::new(0),
            qos2_duplicates: AtomicU64::new(0),
            qos2_completed: AtomicU64::new(0),
            qos2_inbound_full: AtomicU64::new(0),
            bp_paused: AtomicU64::new(0),
            bp_paused_ms: AtomicU64::new(0),
            bp_timeouts: AtomicU64::new(0),
            bp_holding: AtomicU64::new(0),
        }
    }
}

// Relaxed throughout: statistics, each written by one core.
static SHARDS: [Shard; MAX_CPUS] = [const { Shard::new() }; MAX_CPUS];
/// Percent busy per core over the last window (`dataplane::Idle`).
pub static BUSY: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(0) }; MAX_CPUS];
/// The data partition and what SQLite uses of it (the DB core writes them).
pub static DISK_TOTAL: AtomicU64 = AtomicU64::new(0);
pub static DISK_USED: AtomicU64 = AtomicU64::new(0);
/// Console lines a reader was too slow for, all shards.
static CONSOLE_DROPPED: AtomicU64 = AtomicU64::new(0);

/// The per-core state of the system topics and the console.
pub struct Sys {
    me: usize,
    /// This core's shard reports and publishes (the dispatcher core of a
    /// multicore system has no sessions).
    active: bool,
    cursor: u64,
    next_stats_ms: u64,
    next_refresh_ms: u64,
    limiter: Limiter,
    /// Commands refused by the rate limit, for the rate-limited log.
    limited: u64,
    reboot_at_ms: Option<u64>,
    /// Drops already reported in the log: slow subscriber, offline, QoS 1
    /// queue full, publish rate; and when the last line was written.
    drops_seen: [u64; 4],
    drops_logged_ms: u64,
    /// Publisher pauses (and ms paused, pauses that ran out) at the last line.
    bp_seen: (u64, u64, u64),
    /// This shard's clients were told the broker stops.
    told_stopping: bool,
}

impl Sys {
    pub fn new(me: usize, n: usize) -> Self {
        Self {
            me,
            active: dataplane::workers(n).contains(&me),
            // From the start: a new subscriber replays what was logged
            // before this shard existed (the ring's size).
            cursor: 0,
            next_stats_ms: 0,
            next_refresh_ms: 0,
            limiter: Limiter::new(BURST, PERIOD_MS),
            limited: 0,
            reboot_at_ms: None,
            drops_seen: [0; 4],
            drops_logged_ms: 0,
            bp_seen: (0, 0, 0),
            told_stopping: false,
        }
    }

    /// The first pass, when the shard is made and before its loop runs (so
    /// outside the handler watchdog): the first report, every retained
    /// `$SYS/broker/...` topic and the first console lines.
    ///
    /// The first pass does once what later passes do in part: each retained
    /// topic is new to the shard (an entry made, not replaced) and, under an
    /// emulator (TCG), every line of this code runs for the first time and is
    /// translated then. In the loop that cost was charged to the output
    /// handler's `sys` step: 22 to 24 ms of running time on a CI runner with
    /// v0.5, 27 ms once v0.6.0 added 14 topics (per address limit, IOMMU),
    /// over the 25 ms budget of the slow-log scenarios. Here no connection
    /// waits for it, and the loop's passes after it are the steady ones.
    pub fn start(&mut self, broker: &mut Broker, now_ms: u64) {
        if !self.active {
            return;
        }
        self.next_stats_ms = now_ms + STATS_MS;
        self.report(broker, now_ms);
        self.next_refresh_ms = now_ms + REFRESH_MS;
        refresh(broker);
        self.console(broker);
    }

    /// One loop pass: counters, console lines, due topics, requests.
    pub fn poll(&mut self, broker: &mut Broker, now_ms: u64) {
        if !self.active {
            return;
        }
        if now_ms >= self.next_stats_ms {
            self.next_stats_ms = now_ms + STATS_MS;
            self.report(broker, now_ms);
        }
        if now_ms >= self.next_refresh_ms {
            self.next_refresh_ms = now_ms + REFRESH_MS;
            refresh(broker);
        }
        self.console(broker);
        let requests: alloc::vec::Vec<SysRequest> = broker.drain_sys_requests().collect();
        for r in requests {
            match r.kind {
                SysKind::Query => self.query(broker, &r, now_ms),
                SysKind::Console => self.command(broker, &r, now_ms),
            }
        }
        // Relaxed: a flag; the clients are told within the reboot's delay.
        if !self.told_stopping && STOPPING.load(Ordering::Relaxed) {
            self.told_stopping = true;
            let n = broker.shut_down();
            if n > 0 {
                urmqtt_log::info!(
                    "mqtt: core {}: {n} MQTT 5.0 client(s) told DISCONNECT 0x8b (server shutting down)",
                    self.me
                );
            }
        }
        if self.reboot_at_ms.is_some_and(|t| now_ms >= t) {
            crate::power::reboot();
        }
    }

    /// Writes this shard's counters for the readers.
    fn report(&mut self, broker: &Broker, now_ms: u64) {
        let st = broker.stats();
        let fs = broker.flow_stats();
        // Loss under overload is deliberate and bounded, and never silent: at
        // most one line every 10 s per core, with the counts by cause.
        let now = [
            st.dropped_backpressure,
            st.dropped_offline,
            st.dropped_queue_full,
            st.dropped_rate,
        ];
        let bp = (fs.pauses, fs.paused_ms, fs.timeouts);
        if (now != self.drops_seen || bp != self.bp_seen)
            && now_ms.saturating_sub(self.drops_logged_ms) >= 10_000
        {
            let d = |i: usize| {
                now.get(i)
                    .copied()
                    .unwrap_or(0)
                    .saturating_sub(self.drops_seen.get(i).copied().unwrap_or(0))
            };
            if now != self.drops_seen {
                urmqtt_log::warn!(
                    "mqtt: core {} did not deliver, since the last report: QoS 0 {} to a slow subscriber, {} to an offline one; QoS 1 {} (queue full); {} publish(es) over the rate limit",
                    self.me,
                    d(0),
                    d(1),
                    d(2),
                    d(3)
                );
            }
            if bp != self.bp_seen {
                // ADR-269: the other side of "slow subscriber": publishers
                // that were not read instead.
                urmqtt_log::info!(
                    "mqtt: core {} paused {} publisher(s) for a full single subscriber since the last report, {} ms in all, {} ran out (read and dropped again)",
                    self.me,
                    bp.0 - self.bp_seen.0,
                    bp.1 - self.bp_seen.1,
                    bp.2 - self.bp_seen.2
                );
            }
            self.drops_seen = now;
            self.bp_seen = bp;
            self.drops_logged_ms = now_ms;
        }
        let Some(s) = SHARDS.get(self.me) else { return };
        s.online.store(st.online as u64, Ordering::Relaxed);
        s.sessions.store(st.sessions as u64, Ordering::Relaxed);
        s.subscriptions
            .store(st.subscriptions as u64, Ordering::Relaxed);
        s.retained.store(st.retained as u64, Ordering::Relaxed);
        s.published.store(st.published, Ordering::Relaxed);
        s.delivered.store(st.delivered, Ordering::Relaxed);
        s.dropped_backpressure
            .store(st.dropped_backpressure, Ordering::Relaxed);
        s.dropped_offline
            .store(st.dropped_offline, Ordering::Relaxed);
        s.dropped_queue_full
            .store(st.dropped_queue_full, Ordering::Relaxed);
        s.dropped_rate.store(st.dropped_rate, Ordering::Relaxed);
        s.qos2_received.store(st.qos2_received, Ordering::Relaxed);
        s.qos2_duplicates
            .store(st.qos2_duplicates, Ordering::Relaxed);
        s.qos2_completed.store(st.qos2_completed, Ordering::Relaxed);
        s.qos2_inbound_full
            .store(st.qos2_inbound_full, Ordering::Relaxed);
        s.bp_paused.store(fs.pauses, Ordering::Relaxed);
        s.bp_paused_ms.store(fs.paused_ms, Ordering::Relaxed);
        s.bp_timeouts.store(fs.timeouts, Ordering::Relaxed);
        s.bp_holding.store(fs.holding, Ordering::Relaxed);
        crate::mqtt5::report(self.me, &st);
    }

    /// New kernel log lines to `$SYS/console/out`.
    fn console(&mut self, broker: &mut Broker) {
        if urmqtt_log::console_next() == self.cursor {
            return;
        }
        let lost = urmqtt_log::console_read(&mut self.cursor, LINES_PER_PASS, |r| {
            let mut line = String::new();
            let ns = r.ns;
            let _ = core::fmt::Write::write_fmt(
                &mut line,
                format_args!(
                    "[{:>5}.{:06}] {} {}",
                    ns / 1_000_000_000,
                    (ns / 1_000) % 1_000_000,
                    tag(r.level),
                    r.text()
                ),
            );
            broker.console_line(&line);
        });
        if lost > 0 {
            CONSOLE_DROPPED.fetch_add(lost, Ordering::Relaxed);
            let mut line = String::new();
            let _ = core::fmt::Write::write_fmt(
                &mut line,
                format_args!("console: {lost} line(s) dropped, the reader was behind"),
            );
            broker.console_line(&line);
        }
    }

    fn query(&mut self, broker: &mut Broker, r: &SysRequest, now_ms: u64) {
        if !self.limiter.allow(now_ms) {
            self.limited += 1;
            return;
        }
        debug!("console: {} queried $SYS/query/info", r.from);
        // This shard's counters as of now, not of its last report (up to
        // `STATS_MS` old): the asking client is counted, also when it
        // connected after that report.
        self.report(broker, now_ms);
        let (mut busy, mut accepted) = ([0u8; MAX_CPUS], [0u64; MAX_CPUS]);
        let mut queues = [NetQueueSys::default(); MAX_PAIRS];
        let v6 = crate::netproto::v6_info();
        let info = collect(&mut busy, &mut accepted, &mut queues, &v6);
        broker.sys_publish(sys::QUERY_INFO_RESPONSE, sys::json(&info).as_bytes());
    }

    fn command(&mut self, broker: &mut Broker, r: &SysRequest, now_ms: u64) {
        let shown = printable(&r.payload);
        if !self.limiter.allow(now_ms) {
            self.limited += 1;
            if self.limited.is_power_of_two() {
                urmqtt_log::audit(format_args!(
                    "console: {} command refused: rate limit ({} so far)",
                    r.from, self.limited
                ));
            }
            broker.console_line("error: rate limit, try again in a few seconds");
            return;
        }
        let cmd = match sys::parse(&r.payload) {
            Ok(c) => c,
            Err(why) => {
                urmqtt_log::audit(format_args!(
                    "console: {} command refused ({}): {:?}",
                    r.from,
                    why.reason(),
                    shown
                ));
                broker.console_line(&refusal_text(why));
                return;
            }
        };
        urmqtt_log::audit(format_args!("console: {} ran {:?}", r.from, shown));
        match cmd {
            Command::Help => {
                for l in sys::HELP {
                    broker.console_line(l);
                }
            }
            Command::Status => {
                let (mut busy, mut accepted) = ([0u8; MAX_CPUS], [0u64; MAX_CPUS]);
                let mut queues = [NetQueueSys::default(); MAX_PAIRS];
                let v6 = crate::netproto::v6_info();
                let info = collect(&mut busy, &mut accepted, &mut queues, &v6);
                for l in sys::status_lines(
                    &info,
                    level_name(urmqtt_log::level()),
                    level_name(urmqtt_log::max_level()),
                ) {
                    broker.console_line(&l);
                }
            }
            Command::LogLevel(l) => {
                urmqtt_log::set_level(to_log_level(l));
                let mut line = String::new();
                let _ = core::fmt::Write::write_fmt(
                    &mut line,
                    format_args!(
                        "log level is now {} (build maximum {})",
                        level_name(urmqtt_log::level()),
                        level_name(urmqtt_log::max_level())
                    ),
                );
                broker.console_line(&line);
            }
            Command::Reboot => {
                warn!("console: rebooting at the request of {}", r.from);
                broker.console_line("rebooting in 1 s");
                self.reboot_at_ms = Some(now_ms + REBOOT_DELAY_MS);
                // Relaxed: see `STOPPING`.
                STOPPING.store(true, Ordering::Relaxed);
            }
        }
    }
}

/// Publishes every retained `$SYS/broker/...` topic (and the served
/// diagnostics report) into this shard.
fn refresh(broker: &mut Broker) {
    let (mut busy, mut accepted) = ([0u8; MAX_CPUS], [0u64; MAX_CPUS]);
    let mut queues = [NetQueueSys::default(); MAX_PAIRS];
    let v6 = crate::netproto::v6_info();
    let info = collect(&mut busy, &mut accepted, &mut queues, &v6);
    sys::topics(&info, |t, v| broker.sys_publish_retained(t, v.as_bytes()));
    if let Some(report) = crate::diag::served_report() {
        broker.sys_publish_retained("$SYS/diag/report", report.as_bytes());
    }
}

/// The numbers of all cores: what `$SYS/broker/...`, `status` and the query
/// report. `busy` holds the per-core percentages (and bounds the core count);
/// `queues` the NIC's queue pairs in use (ADR-312).
pub fn collect<'a>(
    busy: &'a mut [u8; MAX_CPUS],
    accepted: &'a mut [u64; MAX_CPUS],
    queues: &'a mut [NetQueueSys; MAX_PAIRS],
    v6: &'a crate::netproto::V6Info,
) -> Info<'a> {
    let cores = crate::smp::count().clamp(1, MAX_CPUS);
    // Relaxed: statistics.
    let pairs = (dataplane::QUEUE_PAIRS.load(Ordering::Relaxed) as usize).clamp(1, MAX_PAIRS);
    for (k, (q, c)) in queues
        .iter_mut()
        .zip(dataplane::QUEUES.iter())
        .enumerate()
        .take(pairs)
    {
        *q = NetQueueSys {
            received: c.received.load(Ordering::Relaxed),
            sent: c.sent.load(Ordering::Relaxed),
            forwarded: c.forwarded.load(Ordering::Relaxed),
            interrupts: crate::devices::net_queue_irqs(k),
        };
    }
    for (b, a) in busy.iter_mut().zip(BUSY.iter()) {
        *b = a.load(Ordering::Relaxed);
    }
    for (b, a) in accepted.iter_mut().zip(dataplane::ACCEPTED_TOTAL.iter()) {
        *b = a.load(Ordering::Relaxed);
    }
    let (mut online, mut sessions, mut subs, mut published, mut delivered) = (0, 0, 0, 0, 0);
    let mut retained = 0;
    let mut drops = urmqtt_broker::sys::Drops::default();
    let mut qos2 = urmqtt_broker::sys::Qos2::default();
    let mut bp = urmqtt_broker::sys::Backpressure {
        single: crate::backpressure::enabled(),
        ..Default::default()
    };
    for s in SHARDS.iter() {
        qos2.received += s.qos2_received.load(Ordering::Relaxed);
        qos2.duplicates += s.qos2_duplicates.load(Ordering::Relaxed);
        qos2.completed += s.qos2_completed.load(Ordering::Relaxed);
        qos2.inbound_full += s.qos2_inbound_full.load(Ordering::Relaxed);
        bp.paused += s.bp_paused.load(Ordering::Relaxed);
        bp.paused_ms += s.bp_paused_ms.load(Ordering::Relaxed);
        bp.timeouts += s.bp_timeouts.load(Ordering::Relaxed);
        bp.holding += s.bp_holding.load(Ordering::Relaxed);
        drops.slow_subscriber += s.dropped_backpressure.load(Ordering::Relaxed);
        drops.offline += s.dropped_offline.load(Ordering::Relaxed);
        drops.qos1_queue_full += s.dropped_queue_full.load(Ordering::Relaxed);
        drops.publish_rate += s.dropped_rate.load(Ordering::Relaxed);
        online += s.online.load(Ordering::Relaxed);
        sessions += s.sessions.load(Ordering::Relaxed);
        subs += s.subscriptions.load(Ordering::Relaxed);
        published += s.published.load(Ordering::Relaxed);
        delivered += s.delivered.load(Ordering::Relaxed);
        // Every shard holds a replica of the retained messages.
        retained = retained.max(s.retained.load(Ordering::Relaxed));
    }
    // Relaxed: statistics.
    drops.cross_core = dataplane::ROUTE_DROPPED.load(Ordering::Relaxed);
    let by = |site: dataplane::DropSite| {
        dataplane::DROPPED_BY
            .get(site as usize)
            .map_or(0, |d| d.load(Ordering::Relaxed))
    };
    drops.frames_steer = by(dataplane::DropSite::Steer);
    drops.frames_worker_tx = by(dataplane::DropSite::WorkerTx);
    drops.frames_nic = by(dataplane::DropSite::NicTx) + by(dataplane::DropSite::NicTxLocal);
    let (free, cap) = crate::vm::HEAP.stats().unwrap_or((0, 0));
    Info {
        version: crate::VERSION,
        uptime_s: urmqtt_arch::time::uptime_ns() / 1_000_000_000,
        arch: crate::boot::ARCH,
        busy: busy.get(..cores).unwrap_or(&[]),
        memory_total: cap as u64,
        memory_used: cap.saturating_sub(free) as u64,
        disk_total: DISK_TOTAL.load(Ordering::Relaxed),
        disk_used: DISK_USED.load(Ordering::Relaxed),
        clients_connected: online,
        clients_total: sessions,
        subscriptions: subs,
        retained,
        messages_received: published,
        messages_sent: delivered,
        connections_refused: dataplane::refused_total(),
        server_cert_days: crate::ops::server_cert_days(),
        time_source: crate::boot::clock_source().name(),
        time_offset_ms: crate::boot::clock_offset_ms(),
        entropy_source: crate::devices::entropy_source_name(),
        console_dropped: CONSOLE_DROPPED.load(Ordering::Relaxed),
        net_mtu: crate::netproto::mtu().0,
        net_queues: queues.get(..pairs).unwrap_or(&[]),
        ipv6: urmqtt_broker::sys::Ipv6Sys {
            mode: v6.mode,
            link_local: &v6.link_local,
            global: &v6.global,
            router: &v6.router,
            mtu: v6.mtu,
            frames_in: v6.frames_in,
            dropped: v6.dropped,
            fragments: v6.fragments,
            ext_headers: v6.ext_headers,
            dad_duplicate: v6.dad_duplicate,
            prefixes_ignored: v6.prefixes_ignored,
        },
        drops,
        qos2,
        backpressure: bp,
        mqtt5: crate::mqtt5::info(),
        handshakes: {
            let t = dataplane::handshake_totals();
            urmqtt_broker::sys::Handshakes {
                started: t.started,
                done: t.done,
                failed: t.failed,
                timed_out: t.timed_out,
                refused: t.refused,
                syn_dropped: t.syn_dropped,
                in_flight: t.in_flight,
                in_flight_max: u64::from(t.in_flight_max),
                slow: t.slow,
                latency_sum_ms: t.latency_sum_ms,
                latency_max_ms: u64::from(t.latency_max_ms),
            }
        },
        per_address: {
            let (limit, t) = crate::conn_limit::info();
            urmqtt_broker::sys::PerAddress {
                limit,
                established: t.established,
                addresses: u64::from(t.addresses),
                peak: u64::from(t.peak),
                syn_dropped: dataplane::syn_dropped_by_reason()
                    .get(urmqtt_net::admission::Reason::PerIpEstablished as usize)
                    .copied()
                    .unwrap_or(0),
                refused: dataplane::refused_by_reason()
                    .get(urmqtt_net::admission::Reason::PerIpEstablished as usize)
                    .copied()
                    .unwrap_or(0),
                untracked: t.untracked,
            }
        },
        accepted: accepted.get(..cores).unwrap_or(&[]),
        plaintext: crate::plain::info(),
        websocket: crate::websocket::info(),
        iommu: crate::iommu::sys(),
        bridge: crate::bridge::sys(),
    }
}

/// The command text for the audit log: printable ASCII only, else a note.
fn printable(payload: &[u8]) -> String {
    if payload.len() <= sys::MAX_COMMAND && payload.iter().all(|b| (0x20..0x7f).contains(b)) {
        String::from_utf8_lossy(payload).into_owned()
    } else {
        alloc::format!("<{} byte(s), not a plain command>", payload.len())
    }
}

fn refusal_text(why: Refused) -> String {
    alloc::format!("error: {}; try: help", why.reason())
}

const fn tag(l: LogLevel) -> &'static str {
    match l {
        LogLevel::Error => "ERROR",
        LogLevel::Warn => "WARN ",
        LogLevel::Info => "INFO ",
        LogLevel::Debug => "DEBUG",
        LogLevel::Trace => "TRACE",
    }
}

const fn level_name(l: LogLevel) -> &'static str {
    match l {
        LogLevel::Error => "error",
        LogLevel::Warn => "warn",
        LogLevel::Info => "info",
        LogLevel::Debug => "debug",
        LogLevel::Trace => "trace",
    }
}

const fn to_log_level(l: Level) -> LogLevel {
    match l {
        Level::Error => LogLevel::Error,
        Level::Warn => LogLevel::Warn,
        Level::Info => LogLevel::Info,
        Level::Debug => LogLevel::Debug,
        Level::Trace => LogLevel::Trace,
    }
}
