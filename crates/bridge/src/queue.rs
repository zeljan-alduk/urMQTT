//! The bridge's queue: bounded in messages and in bytes, in order, with the
//! messages that were written and wait for a PUBACK at its front.

use alloc::collections::VecDeque;

/// What the queue holds. The kernel's message is the broker's shared
/// `Arc`, so a queued message is not copied; the tests use plain values.
pub trait Message {
    fn topic(&self) -> &str;
    fn payload(&self) -> &[u8];
    /// The bytes this message keeps on the heap while it is queued (for the
    /// byte bound). More than topic and payload if it holds more.
    fn cost(&self) -> usize {
        self.topic().len() + self.payload().len()
    }
    /// Its expiry (MQTT 5.0 Message Expiry Interval) has passed: it is
    /// dropped instead of sent.
    fn expired(&self, _now_ms: u64) -> bool {
        false
    }
}

/// Bytes counted for every queued message on top of [`Message::cost`]: its
/// queue entry and the allocation headers.
pub const ENTRY_OVERHEAD: usize = 64;

/// The two bounds of the queue; both hold at all times.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    pub messages: usize,
    pub bytes: usize,
}

/// What happens to a message that does not fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Full {
    /// The oldest messages that were not written yet make room (the queue
    /// keeps the newest).
    DropOldest,
    /// The new message is dropped (the queue keeps the oldest).
    DropNewest,
}

pub(crate) struct Entry<M> {
    pub msg: M,
    cost: usize,
    pub qos1: bool,
    pub retain: bool,
    /// It was written into a connection that ended before its PUBACK.
    pub dup: bool,
    /// Its packet id while in flight.
    pub id: u16,
    pub sent_at_ms: u64,
}

/// What [`Queue::push`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Pushed {
    /// Queued, after dropping this many older messages.
    Queued { evicted: usize },
    /// Not queued: the queue is full of what cannot be dropped, or the
    /// policy keeps the oldest.
    Refused,
    /// Not queued: larger than the whole byte bound.
    TooLarge,
}

pub(crate) struct Queue<M> {
    q: VecDeque<Entry<M>>,
    bytes: usize,
    /// The first `inflight` entries are QoS 1 messages written and not yet
    /// acknowledged, in the order they were written.
    inflight: usize,
    bounds: Bounds,
    full: Full,
}

impl<M: Message> Queue<M> {
    pub fn new(bounds: Bounds, full: Full) -> Self {
        Self {
            q: VecDeque::new(),
            bytes: 0,
            inflight: 0,
            bounds,
            full,
        }
    }

    pub fn bounds(&self) -> Bounds {
        self.bounds
    }

    pub fn len(&self) -> usize {
        self.q.len()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn inflight(&self) -> usize {
        self.inflight
    }

    fn fits(&self, cost: usize) -> bool {
        self.q.len() < self.bounds.messages && self.bytes + cost <= self.bounds.bytes
    }

    pub fn push(&mut self, msg: M, qos1: bool, retain: bool) -> Pushed {
        let cost = msg.cost().saturating_add(ENTRY_OVERHEAD);
        if cost > self.bounds.bytes || self.bounds.messages == 0 {
            return Pushed::TooLarge;
        }
        let mut evicted = 0;
        if !self.fits(cost) {
            if self.full == Full::DropNewest {
                return Pushed::Refused;
            }
            // Only what was not written yet can go: a message in flight may
            // already be with the upstream, and its PUBACK must find it. If
            // dropping every waiting message would not make room, none is
            // dropped.
            let held: usize = self.q.iter().take(self.inflight).map(|e| e.cost).sum();
            if self.inflight >= self.bounds.messages || held + cost > self.bounds.bytes {
                return Pushed::Refused;
            }
            while !self.fits(cost) {
                let Some(e) = self.q.remove(self.inflight) else {
                    return Pushed::Refused;
                };
                self.bytes = self.bytes.saturating_sub(e.cost);
                evicted += 1;
            }
        }
        self.bytes += cost;
        self.q.push_back(Entry {
            msg,
            cost,
            qos1,
            retain,
            dup: false,
            id: 0,
            sent_at_ms: 0,
        });
        Pushed::Queued { evicted }
    }

    /// The next message to write, if any.
    pub fn next(&self) -> Option<&Entry<M>> {
        self.q.get(self.inflight)
    }

    /// The next message was written at QoS 0, or is not to be sent at all:
    /// it leaves the queue.
    pub fn remove_next(&mut self) {
        if let Some(e) = self.q.remove(self.inflight) {
            self.bytes = self.bytes.saturating_sub(e.cost);
        }
    }

    /// The next message was written at QoS 1 with packet id `id`: it stays,
    /// in flight, until its PUBACK. Returns whether it was a resend.
    pub fn mark_sent(&mut self, id: u16, now_ms: u64) -> bool {
        let Some(e) = self.q.get_mut(self.inflight) else {
            return false;
        };
        e.id = id;
        e.sent_at_ms = now_ms;
        self.inflight += 1;
        e.dup
    }

    /// Whether `id` is the packet id of a message in flight.
    pub fn id_in_flight(&self, id: u16) -> bool {
        self.q.iter().take(self.inflight).any(|e| e.id == id)
    }

    /// The PUBACK for `id`: its message leaves the queue. False if no
    /// message in flight has that id.
    pub fn ack(&mut self, id: u16) -> bool {
        let Some(i) = self.q.iter().take(self.inflight).position(|e| e.id == id) else {
            return false;
        };
        if let Some(e) = self.q.remove(i) {
            self.bytes = self.bytes.saturating_sub(e.cost);
            self.inflight -= 1;
        }
        true
    }

    /// When the oldest message in flight was written.
    pub fn oldest_sent_ms(&self) -> Option<u64> {
        (self.inflight > 0)
            .then(|| self.q.front().map(|e| e.sent_at_ms))
            .flatten()
    }

    /// The connection ended: what was in flight is to be written again,
    /// first and in order, marked as a duplicate.
    pub fn requeue_inflight(&mut self) {
        for e in self.q.iter_mut().take(self.inflight) {
            e.dup = true;
            e.id = 0;
        }
        self.inflight = 0;
    }
}
