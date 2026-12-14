//! ADR-400, ADR-401: the collectors' record ring, in a process of its own
//! (the ring is global). Nothing is kept before `enable_records`; after it
//! every line is a numbered record, each reader has its own cursor, and a
//! reader that is behind loses exactly what the ring overwrote.

use std::sync::atomic::{AtomicU64, Ordering};

use urmqtt_log::{Level, RECORDS, enable_records, log, records_next, records_read};

static CLOCK: AtomicU64 = AtomicU64::new(1_000);

fn clock() -> u64 {
    // 20 ms per call: two rate-limit tokens per line, so nothing here is
    // suppressed (the limit is 100 lines a second after a burst of 300).
    CLOCK.fetch_add(20_000_000, Ordering::SeqCst)
}

fn cpu() -> usize {
    0
}

fn read(cursor: &mut u64, max: usize) -> (Vec<String>, u64) {
    let mut out = Vec::new();
    let lost = records_read(cursor, max, |r| out.push(r.text().to_owned()));
    (out, lost)
}

#[test]
fn every_collector_reads_the_whole_ring_with_its_own_cursor() {
    urmqtt_log::set_clock(clock);
    urmqtt_log::set_cpu(cpu);
    urmqtt_log::set_max_level(Level::Info);
    // What the ring costs every image, in `.bss` (ADR-401).
    assert_eq!(
        std::mem::size_of::<urmqtt_log::Record>() * RECORDS,
        136 * 1024
    );

    // Off until a collector is configured: nothing is kept, nothing is read.
    log(Level::Info, format_args!("before a collector"));
    assert_eq!(records_next(), 0);
    let mut early = 0;
    assert_eq!(read(&mut early, usize::MAX), (vec![], 0));

    // On: the boot's lines wait for both collectors.
    enable_records();
    for i in 0..10 {
        log(Level::Info, format_args!("boot {i}"));
    }
    assert_eq!(records_next(), 10);
    let boot: Vec<String> = (0..10).map(|i| format!("boot {i}")).collect();

    // The TLS shipper takes them at once; the UDP collector is unreachable
    // and takes them later: it still gets every one (v0.6.0's single drain
    // gave them to whoever came first).
    let (mut tls, mut udp) = (0u64, 0u64);
    assert_eq!(read(&mut tls, usize::MAX), (boot.clone(), 0));
    assert_eq!(read(&mut tls, usize::MAX), (vec![], 0));
    log(Level::Warn, format_args!("after the boot"));
    let (got, lost) = read(&mut udp, 4);
    assert_eq!(
        (got.as_slice(), lost),
        (&boot[..4], 0),
        "at most `max` a pass"
    );
    assert_eq!(udp, 4);
    assert!(udp < records_next(), "the reader knows it is behind");
    let (got, lost) = read(&mut udp, usize::MAX);
    assert_eq!(lost, 0);
    assert_eq!(got.len(), 7);
    assert_eq!(got[..6], boot[4..]);
    assert_eq!(got[6], "after the boot");
    assert_eq!(udp, records_next());
    assert_eq!(read(&mut tls, usize::MAX).0, ["after the boot"]);

    // A reader that is behind by more than the ring loses the oldest,
    // counted, and gets the newest `RECORDS` in order; one that keeps up
    // loses nothing.
    let extra = 25;
    for i in 0..RECORDS + extra {
        log(Level::Info, format_args!("flood {i}"));
        if i % 100 == 99 {
            let (got, lost) = read(&mut tls, usize::MAX);
            assert_eq!((got.len(), lost), (100, 0));
        }
    }
    let (got, lost) = read(&mut udp, usize::MAX);
    assert_eq!(lost, extra as u64);
    assert_eq!(got.len(), RECORDS);
    assert_eq!(got[0], format!("flood {extra}"));
    assert_eq!(got[RECORDS - 1], format!("flood {}", RECORDS + extra - 1));
    assert_eq!(udp, records_next());
    let (got, lost) = read(&mut tls, usize::MAX);
    assert_eq!((got.len(), lost), ((RECORDS + extra) % 100, 0));

    // A new reader starts with what the ring still holds.
    let mut late = 0;
    let (got, lost) = read(&mut late, usize::MAX);
    assert_eq!(got.len(), RECORDS);
    assert_eq!(lost, records_next() - RECORDS as u64);
}
