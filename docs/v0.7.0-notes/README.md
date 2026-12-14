# Notes of the work after v0.6.0

The work was cut short on 2026-12-14 at the owner's request, so it could finish in about 30 minutes. Only four
item branches are merged into `release-v0.7.0`. Every other item stays on its own branch `v070/<key>` in the
local repository, for the next version. Testing was reduced on purpose: see "What was checked" below.

## Merged

| Item | Notes | Review |
|---|---|---|
| advisories-deps: the scheduled advisory check, dependency updates, D-17 assessment | [advisories-deps.md](advisories-deps.md) | passed (2 low) |
| fuzz-ipv6nd: the `ipv6_nd` crash of the scheduled fuzz job | [fuzz-ipv6nd.md](fuzz-ipv6nd.md) | 1 medium open: ADR-390's impact sentence about the drop counter is wrong for the MLDv1 Done and for reports to other nodes' groups (text only, no code) |
| logtls-ring: F-B2-1, log shipping over TLS without `syslog_udp`, plus the ring size and per-collector cursors | [logtls-ring.md](logtls-ring.md) | passed (1 low) |
| next8-bridge: the export bridge (NEXT-8), configuration format 24 | [next8-bridge.md](next8-bridge.md) | passed (1 low) |

## Not merged, kept on their branches

Implemented, with an open medium review finding or a configuration format collision (each of these takes format
24, which the bridge now holds; the merge has to renumber):

- `v070/ipv6-fixes` (F-B3-1, F-B0-1; format 24), `v070/next10-dns` (format 24), `v070/next9-metrics-tls` (format
  24), `v070/topic-alias-out` (format 24): not reviewed yet.
- `v070/its-rx-irq` (F-B3-2): medium finding, tables zeroed through the cache are not cleaned on the
  non-shareable path (`crates/arch-aarch64/src/its.rs`).
- `v070/now16-diskkey`: medium finding, a TOML import that names a refused key file keeps the previous disk key
  (`tools/builder/web/src/ui.js`).
- `v070/now11-vet-imports`: medium finding, ADR-505 credits `cc` 1.11.0 to an imported audit that is the
  project's own.
- `v070/vps-record`: medium finding, `docs/perf-results/vps-2026-11-11/SUMMARY.md` is missing.
- `v070/next11-ab`, `v070/now3-pki-e2e`, `v070/control-reply`, `v070/later11-4kn`, `v070/later5-iommu`,
  `v070/now10-fuzz-sqlite`, `v070/now17-ci`, `v070/wills` (store schema change): implemented, not reviewed.
- `v070/now9-ct`: partial, not reviewed.
- `v070/later10-x9`, `v070/now8-fuzz-virtio`, `v070/now13-heapcache`: stopped during implementation.
- `v070/sec-lows`: private (security fixes); never pushed, merged only at release time.

Not started: NEXT-1 rest (UDP over IPv6), UEFI runtime variables (A295-W1, H8-W6), run-time accounts rest,
kernel-as-library seams, multiqueue without RSS, QoS 2 across a crash, names and IPv6 for outbound connections.

Seen and not investigated: `broker_acl` failed once in the scheduled fuzz run of 2026-12-11 (run 48858890718,
`SUBACK only after a SUBSCRIBE`, `crates/broker/tests/acl_oracle/mod.rs:2030`).

## What was checked on the merged branch

Reduced on purpose. Run on this branch after the merges (Apple M-series Mac): `cargo fmt --check`, both release
kernels (aarch64, x86_64), `clippy --workspace --all-targets -D warnings`, and the host tests of the crates the
merges touched. Not run on the merged branch: the full workspace tests, any smoke suite, Miri, fuzzing, `make
repro`, the builder tests. The item branches ran their own smoke groups and fuzz targets before the merge (see
each notes file). Nothing ran on a KVM VPS or on hardware.
