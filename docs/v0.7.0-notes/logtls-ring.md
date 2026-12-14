# v0.7.0 notes: logtls-ring, log shipping over TLS without `syslog_udp` (F-B2-1; ADR-400 to ADR-402)

For the release step: the changelog is built from this file. Branch `v070/logtls-ring`, base main at 73443df.

## What was wrong

Finding F-B2-1 of the test run of v0.6.0 on two KVM VPSes (docs/VPS-TEST-PLAN-v0.6.0.md, T8): with
`observability.log_tls` alone the broker connected to the collector (TLS 1.3, certificate verified) and shipped no
record. `boot.rs` switched the record ring on for `observability.syslog_udp` only, and the TLS shipper reads its
records from that ring.

The check written for the fix (every console line against the collector's messages) found two more faults of the
same class on the v0.6.0 code, both of them with `syslog_udp` set (the first is as old as the UDP collector):

- **Neither collector got the first lines of the boot.** The ring kept 128 records; a boot logs more than that
  before the network core first reads the ring (137 console lines up to the TLS connection on the 4-core QEMU
  `virt` machine, 158 on the x86_64 `q35` machine). The 6 to 9 oldest lines were overwritten on aarch64 (the old
  code was not run on x86_64), counted in the statsd counter `urmqtt.log.lost` and said nowhere. OPERATE.md and
  ADR-318 point 4 promised the whole boot.
- **With both collectors, the UDP one depended on the TLS one.** One drain served both, so the UDP collector missed
  what the shipper took while the UDP collector's next hop was unresolved (ADR-318 point 3 said so). Not seen
  under QEMU, where the collector is the router; read from the code.

## What changed

- **The ring is on for either collector** (ADR-400): `Observability::keeps_records()` in `urmqtt-config`
  (`syslog_udp` or `log_tls`), asked by `boot.rs` before the first log line.
- **The ring keeps 512 records and is read with a cursor per collector** (ADR-401): `urmqtt_log::RECORDS` 128 to
  512 (136 KiB of `.bss`, was 34; the kernel file grows by the code only);
  `urmqtt_log::records_read(cursor, max, f)` and `records_next()` replace `drain_records`. `ops.rs` keeps one
  cursor for the UDP collector and one for the TLS shipper, both from record 0. The shipper takes its records at
  every pass into its queue, as before; the UDP collector takes its own when it is reachable, whatever the
  shipper took.
- **At most 64 records a pass to each collector**, and a pass that leaves records behind is followed by the next
  one at the next pass of core 0's loop (not 100 ms later): the boot's records no longer go to the NIC in one
  burst.
- **A loss is said**: `ops: log records overwritten before a collector read them (the ring keeps 512): the UDP
  collector missed N, the TLS collector M`, at most once a minute. `urmqtt.log.lost` is the sum of both readers;
  `urmqtt.ops.unsent` no longer counts records the shipper took from the UDP collector (there are none).
- **Smoke group `logtls`**: four scenarios (was two), each selectable with `SMOKE_SCENARIOS`: `logtls` (both
  collectors, both listening), `logtls-rogue-collector` (unchanged), `logtls-only` (`log_tls` alone: F-B2-1),
  `logtls-udp-only` (`syslog_udp` alone). New test tools `scripts/logship-check.py` (console against collector,
  line by line) and `scripts/syslog-udp-sink.py`. New knob `SMOKE_LOGUDP_PORT` (default: `SMOKE_LOGTLS_PORT` + 1,
  that is `SMOKE_PORT` + 6) and `SMOKE_LOGTLS_WAIT` (seconds to wait for a collector's line, default 30).
- **Documents**: ADR-400 to ADR-402 (ADR-318's status line points at them); AUDIT.md §5 (F-B2-1, LOGSHIP-2,
  LOGSHIP-3, all fixed) and §6b (the ring's bound); OPERATE.md "Log shipping over TLS" (works alone, the whole boot
  log and its three bounds, the new console line, the workaround on v0.6.0); SECURITY.md "Outbound connections"
  (a row for the log that is not at the collector); DEPLOY.md §8; the CI comment of the `logtls` group;
  docs/audit/inventory.md and unsafe.md regenerated (line counts and line numbers only).

## Decisions

- ADR-400: one question decides the ring's switch; the other combinations of collectors were checked.
- ADR-401: 512 records, a cursor per reader, 64 a pass, the loss said in the log. Alternatives weighed there.
- ADR-402: the verification and what is not done.
- ADR-403 and ADR-404 are not used.
- **ADR-319's delivery statement** (at most once: up to 64 KiB written into a connection that then breaks can be
  lost) stays true and is not touched. What was false was ADR-318 point 4 (the boot's records are not lost) and
  the sentence in OPERATE.md; both are true now within the bounds ADR-401 and OPERATE.md name. ADR-318 point 3
  (one drain) is amended by ADR-401.

## Configuration format and store schema

**None.** No configuration key was added or changed (format 23 stays), no store schema change (7 stays). No
number appears anywhere in this change.

## Upgrade and downgrade

- An image without a log collector: nothing changes except 102 KiB more zeroed memory in the kernel.
- `log_tls` alone: the collector now gets the log, from the first line of the boot. On v0.6.0 the workaround is
  to set `syslog_udp` as well.
- `syslog_udp` (alone or with `log_tls`): the collector now also gets the first lines of the boot, and the
  boot's datagrams arrive in passes of 64 instead of one burst of up to 128.
- Statsd: `urmqtt.ops.unsent` can only be lower than before; `urmqtt.log.lost` counts per reader (with both
  collectors a record both missed counts twice).

## Tests run

All on one laptop (Apple M4 Pro, macOS), QEMU with 4 cores and its user network. HVF is hardware virtualisation of
aarch64; TCG is emulation. 2026-12-14.

| What | Command | Result |
|---|---|---|
| Before the fix: the new scenarios on main's code (73443df), aarch64 HVF | `SMOKE_ONLY=logtls SMOKE_PORT=31080 SMOKE_SCENARIOS='^logtls$\|logtls-only\|logtls-udp-only' scripts/smoke.sh --accels hvf` | 0 passed, 3 failed: `logtls` 9 of 137 console lines missing at each collector (128 messages received); `logtls-only` 137 of 137 missing (0 messages, the connection verified); `logtls-udp-only` 6 of 119 missing |
| Smoke group, aarch64 HVF and TCG | `SMOKE_ONLY=logtls SMOKE_PORT=31080 scripts/smoke.sh` | 8 passed, 0 failed. HVF: 137 of 137 console lines at the TLS collector alone, 137 at each of both, 119 at the UDP collector alone. TCG: 138, 138 and 123 |
| Smoke group, x86_64 TCG | `SMOKE_ONLY=logtls SMOKE_PORT=31080 scripts/smoke.sh --arch x86_64 --accels tcg --out build/smoke-x86` | 4 passed, 0 failed: 158 of 158 at the TLS collector alone and at each of both, 141 at the UDP collector alone |
| `observability` (UDP syslog and statsd of the development configuration), aarch64 HVF | `SMOKE_ONLY=misc SMOKE_GROUPS='^observability$' scripts/smoke.sh --accels hvf` | 1 passed |
| `log-slow-flood` (every core logs a line every 25 ms, 4 ms per line at the sinks; no handler over budget, no line lost), aarch64 HVF | the scenario's own lines run from a copy of `smoke.sh` cut before its dispatch (the default run has scenarios `SMOKE_SCENARIOS` does not skip), on port `SMOKE_PORT` + 7, with `NOT:ops: log records overwritten` added | 1 passed |
| Host tests of the crates touched | `cargo test --locked -p urmqtt-log -p urmqtt-config -p urmqtt-kernel` | 63 passed, 0 failed (`either_log_collector_keeps_records` and `every_collector_reads_the_whole_ring_with_its_own_cursor` are new) |
| Both kernels build | `make build ENV=dev`, `make build ENV=dev ARCH=x86_64` | ok (4 598 016 bytes, 176 more than main; 4 779 968 bytes) |
| clippy `-D warnings` | `make clippy-kernel` (aarch64: the kernel in four feature sets, the DB worker in two), `make check-x86` (the same for x86_64), `cargo clippy -p urmqtt-log -p urmqtt-config -p urmqtt-kernel --all-targets` on the host | clean |
| fmt, typos, shellcheck | `cargo fmt --all --check` (workspace and `fuzz/`), `typos`, `shellcheck scripts/smoke.sh` | clean |
| `scripts/audit-inventory.py --check`, `scripts/check-known-issues.py` | | ok (the inventory regenerated) |

The smoke runs of the table were made on the final code (the kernels rebuilt after the last source change). Each
smoke run went through the work area's `heavy` wrapper, one at a time.

## Not done, not verified

- **Not run on a KVM VPS** (the finding came from one) and not against rsyslog, syslog-ng or Fluent Bit: QEMU on
  this laptop and the Python collectors only. "Works under QEMU" is the claim.
- **The ring's overflow is not provoked in a kernel**: no smoke scenario logs 512 lines before the network core
  runs, so the `ops: log records overwritten …` line has only been read in the source. The ring's arithmetic is
  covered by the host test.
- **The UDP collector unreachable at the first pass while the TLS collector is configured** (LOGSHIP-3): host test
  of the two cursors only.
- **A boot of more than 512 lines, a queue smaller than the boot log (`log_tls_queue_kb` < about 24), a flood
  faster than the passes**: still lose the oldest records, counted and said. Bounds, not fixed.
- No fuzz target: no parser of network, device or disk input was added or changed.
- `make check`, `cargo test --workspace`, Miri, the full smoke suite and `make builder-test` were not run (only
  what the change touches), and CI did not run: the branch is not pushed. The Linux runners' QEMU has not seen the
  new scenarios (they need `python3` and `openssl`, as the group did before).
- `$SYS` and the Prometheus endpoint still show neither the log connection nor the lost records (ADR-319).

## Merge notes

- `scripts/smoke.sh`: the `logtls` function was rewritten (a helper `logtls_image` before it); another item that
  edits the same function conflicts. The `logtls` scenario's UDP collector moved from host port 5514 to
  `SMOKE_LOGUDP_PORT`, so the group no longer shares a port with the `observability` scenario.
- `docs/audit/inventory.md` and `unsafe.md` hold line counts and line numbers: regenerate after the merge
  (`python3 scripts/audit-inventory.py`).
- `urmqtt_log::drain_records` is gone; a branch that calls it must use `records_read` with a cursor.
- AUDIT.md §5 gained a table after the NETDOS rows; §6b a row after "Log volume".

## Proposed text

**CHANGELOG (Fixed):**

- **Log shipping over TLS shipped nothing unless `observability.syslog_udp` was set as well** (F-B2-1, found in the
  v0.6.0 test run on a KVM VPS): the broker connected to the collector, verified it and sent no record. The record
  ring is now on for either collector (ADR-400). On v0.6.0, set `syslog_udp` too.
- **The log collectors now get the boot log from its first line.** The record ring kept 128 records and a boot
  logs more before the network core reads it, so both the UDP and the TLS collector lost the first lines (6 to 9
  under QEMU). The ring keeps 512, each collector reads it with its own cursor (a UDP collector no longer misses
  what the TLS shipper took), and a loss is said in the log: `ops: log records overwritten before a collector read
  them …` (ADR-401). Checked line by line against the console under QEMU for `log_tls` alone, `syslog_udp` alone
  and both (ADR-402).

**KNOWN-ISSUES (row "No bridging, no webhooks; the only outbound connection is log shipping over TLS", add):**
In v0.6.0 the TLS collector gets no record unless `observability.syslog_udp` is set as well (F-B2-1, fixed in
v0.7.0, ADR-400); workaround on v0.6.0: set `syslog_udp` too.

**KNOWN-ISSUES (new row, section of operational limits):**
| **The log collectors keep at most 512 records between reads.** A boot that logs more than 512 lines before the network core starts, or a UDP collector unreachable for longer than 512 records last, loses the oldest; the TLS shipper's queue (`log_tls_queue_kb`) drops its oldest when it is smaller than what waits for a connection (a boot is about 22 KiB). Each loss is counted and said in the log. Verified under QEMU only. | The start of a very long boot log, or a stretch of log while a collector was away, is missing at the collector; the serial console has it. | Keep `log_tls_queue_kb` at its default or above; read the console for the boot of a machine with an unusually long memory map. | ADR-401, ADR-402 |

**ROADMAP status line (NEXT-7):** append "F-B2-1 (log shipping shipped nothing without `syslog_udp`) fixed in
v0.7.0 with the boot-log loss of both collectors (ADR-400 to ADR-402); verified under QEMU on both architectures,
not on a VPS."
