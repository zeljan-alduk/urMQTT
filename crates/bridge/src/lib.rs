//! The export bridge's MQTT 3.1.1 client (NEXT-8, ADR-430 to ADR-434).
//!
//! The broker forwards the messages that match its configured topic filters
//! to **one** upstream broker. This crate is the part of that which has no
//! I/O: the kernel owns the TLS connection (`kernel/src/outbound.rs`) and
//! calls in here with what happened; what comes back is bytes to write and,
//! when the upstream misbehaves, a [`Fault`] that ends the connection.
//!
//! - [`Client::push`]: one message for the upstream. It waits in a queue
//!   bounded in **messages and bytes** ([`Bounds`]); when the queue is full
//!   the oldest waiting message or the new one is dropped ([`Full`]) and
//!   counted. Nothing in here grows past the bounds, whatever the upstream
//!   does or does not do: a stalled or absent upstream costs the bounds and
//!   no more.
//! - [`Client::link_up`]: the TLS connection is established; the CONNECT
//!   goes out (clean session, the configured client id, user name and
//!   password).
//! - [`Client::input`]: bytes from the upstream. The bridge subscribes to
//!   nothing, so a 3.1.1 server may send it exactly three packets: CONNACK
//!   (once, first), PUBACK for a packet id in flight, and PINGRESP. Each is
//!   at most four bytes. **Anything else is a fault**: a PUBLISH, a SUBACK,
//!   a second CONNACK, a PUBACK for an id that is not in flight, a packet
//!   longer than four bytes, a malformed one. The reader keeps at most four
//!   bytes of an unfinished packet.
//! - [`Client::poll`]: time and room. The keep-alive PINGREQ, the three
//!   deadlines (CONNACK, silence, PUBACK), and as many queued PUBLISH
//!   packets as the caller has room for: QoS 0 leaves the queue when it is
//!   written, QoS 1 when its PUBACK arrives, with at most [`MAX_INFLIGHT`]
//!   unacknowledged.
//! - [`Client::link_down`]: the connection is gone. What was in flight is
//!   sent again, with DUP, on the next one.
//!
//! Export only: no SUBSCRIBE is ever written, and a PUBLISH from the
//! upstream is a protocol fault, not a message.
//!
//! `no_std`, `forbid(unsafe_code)`, free of panics by lint, host-tested
//! (`src/tests.rs`) and fuzzed (`fuzz/fuzz_targets/bridge_upstream`).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

extern crate alloc;

mod client;
mod queue;

pub use client::{
    CONNACK_TIMEOUT_MS, Client, Fault, MAX_INFLIGHT, MIN_ACK_TIMEOUT_MS, Settings, Stats,
    UPSTREAM_MAX_PACKET,
};
pub use queue::{Bounds, ENTRY_OVERHEAD, Full, Message};

#[cfg(test)]
mod tests;
