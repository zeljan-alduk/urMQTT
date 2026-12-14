# fuzz-ipv6nd: the scheduled fuzz job's `ipv6_nd` crash (ADR-390)

## What and why

The workflow "Fuzz (scheduled)" was red on `main`: of its twelve runs from 1 to 13 December 2026 ten failed, each
with target `ipv6_nd` (the runs of the 8th and the 10th passed: the fuzzer did not reach the input in its 600 s).
The target stopped at
`fuzz/fuzz_targets/ipv6_nd.rs:135`, `our ICMPv6 parses: BadNd`: its check that every frame the interface sends
parses with this host's own parser.

**The input** (79 bytes, now `fuzz/seeds/ipv6_nd/mld-v1-query-during-dad`): a static IPv6 interface; at 6.4 s the
first MLDv2 report and the two duplicate address detection (DAD) probes go out; at 13.1 s an MLDv1 general query
(24 bytes, from a link-local address, hop limit 1) is delivered. The target takes a frame before it runs the timers
of the same pass, as the kernel's loop does (`kernel/src/netproto.rs`: the frames of a pass, then `iface.poll`),
so both addresses are still tentative. The query is answered with one MLDv1 report per solicited-node group, from
`::`, and `ipv6::parse_icmp6` refuses the first of them (`33 33 ff 12 34 56 ... 83 00 17 d3 ...`).

**Which side was wrong: the kernel's parser, in `crates/net`.** Not the sender, and not the fuzz target's check.

- Sending an MLD report from `::` while there is no usable link-local address is what RFC 3590 §4 says for MLDv1
  (Report and Done) and RFC 3810 §5.2.13 for MLDv2. `Host6::send_mld` does that, by design (ADR-331 point 2).
- `parse_icmp6` took from the source `::` only the Neighbour Solicitation, the Router Solicitation and the MLDv2
  report. That list was written together with the fuzz target (`18682311`), when the MLDv2 report was the only
  MLD message this host sent; the NEXT-1 review then added MLDv1 answers for MLDv1 queriers (`92e91a24`) and the
  list was not extended.
- "What we send, we parse" is the right check. It found the same kind of disagreement once before (the MLDv2
  report, fixed with the target).

**The fix** (`crates/net/src/ipv6.rs`): from `::` the parser now also takes the MLDv1 Report (131) and the MLDv1
Done (132, new constant `ICMP6_MLDV1_DONE`), next to the MLDv2 Report (143). They parse as `Icmp6::Other`, which
`Host6::icmp` ignores. Everything else from `::` is refused as before. The sending side and the fuzz target's
check are unchanged.

## Impact on v0.6.0: not a vulnerability

- The kernel never parses its own frames. The assertion that failed exists only in the fuzz target. There is no
  crash, no memory-safety bug and nothing a peer can trigger: `keep_private` is false.
- The MLDv1 reports v0.6.0 sends from `::` are valid frames.
- The one difference a running v0.6.0 broker shows: an MLDv1 Report or Done that another node sends from `::` is
  counted as a dropped IPv6 frame (`$SYS/broker/net/ipv6/dropped`, `urmqtt_ipv6_frames_dropped_total`) and
  discarded. With the fix it is discarded without the count. No state changes either way.

When the kernel sends an MLDv1 report from `::`:

1. the link-local address is a duplicate (another node has it): for as long as the broker runs, for the group of
   a static global address;
2. a query that arrives in the loop pass that ends DAD (answers are at most one a second and the first report
   goes out with the probe, so a query earlier in the DAD second is not answered): the fuzz input's case.

## Decisions (ADR-390)

- Fix the parser, keep the sender and keep the check. Rejected: exempting frames from `::` in the fuzz target
  (hides the next one); not answering queries until the link-local address is in use (RFC 3590 exists for the
  opposite, and a static address behind a duplicate link-local one would lose its group on a snooping bridge);
  an MLDv2 report from `::` to an MLDv1 querier (it does not read them).
- The Done message is accepted although this host never sends one: the rule is what the RFCs allow from `::`.
- ADR-391 to ADR-394 are not used.

## What changed

| File | Change |
|---|---|
| `crates/net/src/ipv6.rs` | `parse_icmp6`: MLDv1 Report and Done taken from `::`; `ICMP6_MLDV1_DONE`; test `mld_from_the_unspecified_address` |
| `crates/net/src/nd.rs` | test `mld_v1_reports_without_a_usable_link_local_address_come_from_unspecified_and_parse`; the query builder of the MLD tests is one function; comment on `send_mld` |
| `fuzz/fuzz_targets/ipv6_nd.rs` | header comment only (the check is unchanged) |
| `fuzz/seeds/ipv6_nd/mld-v1-query-during-dad` | the crash input of the scheduled job, byte for byte |
| `fuzz/seeds/ipv6_nd/mld-v1-query-link-local-duplicate` | a second input: the link-local address is another node's, then an MLDv1 query |
| `scripts/ipv6-relay.py` | `--mld-v1` (one MLDv1 general query once the guest's address is in use; every MLDv1 report printed), `--defend ADDRESS` (answers the guest's DAD probe for it as a second node); the guest's MAC is learned from its `::` frames too |
| `scripts/smoke.sh` | `ipv6-only` has the MLDv1 querier; new scenario `ipv6-lldup`; the relay's UDP ports follow `SMOKE_PORT` (46000 up with the default, as before) |
| `docs/DECISIONS.md` | ADR-390 |
| `docs/AUDIT.md` | the IPv6 parser and SLAAC/DAD rows, the IPv6 strictness row, weakness A390-W1 (fixed) |
| `docs/SECURITY.md`, `docs/OPERATE.md` | the smoke probes; what a duplicate link-local address means |
| `docs/audit/inventory.md` | regenerated (`urmqtt-net` 5835 to 5992 lines, the total) |

## Configuration keys, format and schema numbers

None. No configuration key, no configuration format number (stays 23), no store schema number (stays 7).

`docs/audit/inventory.md` carries line counts (the `urmqtt-net` row and the total): another item that touches any
crate changes the same total line, so the merge step should regenerate it (`scripts/audit-inventory.py`).

## Tests run

All on the owner's laptop (Apple M-series, macOS), 14 December 2026.

| What | Command | Result |
|---|---|---|
| The crash reproduces on the base (`73443df`) | `RUSTFLAGS="--cfg aes_armv8 --cfg polyval_armv8 --cfg chacha20_force_neon" cargo fuzz run ipv6_nd <the decoded input>` (the Makefile's `fuzz` flags) | `panicked at fuzz_targets/ipv6_nd.rs:135:21: our ICMPv6 parses: BadNd [33, 33, ff, 12, 34, 56, ...]` |
| The new host tests fail before the fix | `cargo test -p urmqtt-net --lib -- mld` with the tests and without the parser change | 2 failed (`Err(BadNd)` against `Ok(Other(131))`, the fuzz crash's own frame), 2 passed |
| Host tests of the crate touched | `cargo test --locked -p urmqtt-net` | 62 passed, 0 failed (60 before, 2 new) |
| Both seeds without the fix | `cargo fuzz run ipv6_nd fuzz/seeds/ipv6_nd/<seed>` with the parser change taken out | both stop at the same assertion (`... ff 12 34 56 ...` and `... ff 00 00 10 ...`) |
| Both seeds with the fix | the same | both run clean |
| Fuzz | `make fuzz T=ipv6_nd FUZZ_TIME=300` (one job, 11 seeds, an empty corpus at the start) | 5 716 354 runs in 301 s, no crash, no artifact (coverage 1889 edges, 1524 corpus inputs at the end); afterwards the corpus and the seeds replayed once on the final tree (`-runs=0`, 1536 inputs): clean |
| Lint | `cargo fmt --all --check`, `cd fuzz && cargo fmt --check`, `typos`, `cargo clippy --locked -p urmqtt-net --all-targets -- -D warnings`, `cargo clippy` with `-D warnings` for `urmqtt-kernel` on `aarch64-unknown-none` and on `targets/x86_64-urmqtt-none.json` (default features), `shellcheck scripts/smoke.sh`, `python3 -m py_compile scripts/ipv6-relay.py`, `scripts/audit-inventory.py --check` | clean |
| Both kernels build | `make build ENV=dev`, `make build ENV=dev ARCH=x86_64` | both built |
| Smoke, aarch64, HVF | `SMOKE_ONLY=ipv6 SMOKE_PORT=31000 scripts/smoke.sh --accels hvf` | 4 passed, 0 failed: `ipv6-slirp`, `ipv6-only`, `ipv6-static`, `ipv6-lldup` |
| Smoke, x86_64, TCG | `SMOKE_ONLY=ipv6 SMOKE_PORT=31000 scripts/smoke.sh --arch x86_64 --accels tcg` | 4 passed, 0 failed: the same four |

What the two smoke scenarios show, under QEMU with `scripts/ipv6-relay.py` as the guest's whole link:

- `ipv6-only` (SLAAC): the relay's MLDv1 general query is answered with one MLDv1 report for
  `ff02::1:ff12:3456` from the link-local address (the MLDv1 answer had host tests only until now).
- `ipv6-lldup` (the static image): the relay answers the DAD probe for the guest's link-local address as a second
  node. The kernel logs the address as another node's and never uses it; the static address comes up; a device
  publishes over mTLS to it through the relay; and the relay's MLDv1 query is answered with one report for
  `ff02::1:ff00:10` from `::`, none for the duplicate address's group. This is the fuzz finding's frame on the
  wire, in the state where the kernel sends it for good.

## Not done, not verified

- Not run: `make check` as a whole, `cargo test --workspace`, Miri, Kani, the other fuzz targets, the other smoke
  groups, aarch64 under TCG, the universal ISO. Kernel clippy ran with the default features only, not the
  `selftest`, `virtio-all` and no-default-features variants of `make clippy-kernel`. The change is in `crates/net`
  (one parser rule, one constant, tests) and the smoke harness.
- Nothing on a KVM VPS or on hardware: every result above is a host test, a host fuzz run or QEMU on a laptop.
- Case 2 above (a query in the pass that ends DAD) has the host test and the fuzz seed, not a wire test: the
  window is one loop pass.
- What a real MLD-snooping switch or Linux bridge does with a report from `::` was not tested; the claim is the
  RFCs' text. The relay shows only what the guest sends.
- The fix for the scheduled job is verified locally (macOS, aarch64); the job itself (`ubuntu-24.04-arm`) was not
  run: nothing was pushed. Its cached corpus still holds inputs near the crash, so the first scheduled run after
  the merge is the real confirmation.
- **Seen, not part of this item:** in the scheduled run of 11 December 2026 (run 48858890718) a second target,
  `broker_acl`, failed once (a panic in its oracle, `crates/broker/tests/acl_oracle/mod.rs`). It did not fail in
  the other eleven runs looked at. Not investigated here, so whether the broker or the oracle is wrong is open;
  the crash input is in that run's `crash-broker_acl` artifact.

## Proposed text

**CHANGELOG (Fixed):**

- The IPv6 parser refused an MLDv1 report that the broker itself sends from `::` while its link-local address is
  not usable (RFC 3590); found by the `ipv6_nd` fuzz target, which made the scheduled fuzz job fail. No effect on
  a running broker beyond one statistic: such a report from another node was counted as a dropped IPv6 frame
  (ADR-390).
- Smoke: the `ipv6` group has an MLDv1 querier and a new scenario `ipv6-lldup` (a second node with the broker's
  link-local address); the relay's UDP ports follow `SMOKE_PORT`.

**KNOWN-ISSUES:** nothing to add for this item. The `broker_acl` failure of 11 December needs its own look
before anything is written about it.

**ROADMAP status line (NEXT-1, IPv6):** append "After v0.6.0: the parser takes MLDv1 Report and Done from `::`
(ADR-390, found by `ipv6_nd` in the scheduled fuzz job); smoke `ipv6-lldup` (a duplicate link-local address: the
static address serves, its group is reported from `::`)."
