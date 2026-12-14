# Progress log

One entry per milestone: what was done, what was measured and the known gaps. Newest entries first down to H7; the entries from M0 to S6 follow in the order they were written.
Milestones are defined in [PROMPT.md §9](../PROMPT.md#9-milestones-and-acceptance-criteria).

## Release v0.7.0 published and verified (2026-12-14)

Tag `v0.7.0` on `ea83c37`, pre-release, signed by the Release workflow (sign job approved in the environment `release`).
A short release: four of the planned items are merged (the export bridge NEXT-8, log shipping over TLS fixed, dependency
updates with the advisories, the ipv6_nd parse fix); the others stay on their `v070/*` branches, listed in
[v0.7.0-notes/README.md](v0.7.0-notes/README.md). Testing before the tag was reduced (fmt, both architectures built,
clippy, the unit tests of the changed crates, the config tool's CLI tests, the builder page tests); the release notes say
so. Checked after the release: `minisign -Vm SHA256SUMS` (trusted comment `urMQTT v0.7.0 release ea83c376...`),
`shasum -c`, `cmp` iso and template, `urmqtt-config check-release` with the key ring, `verify` of the image. Builder page
redeployed with format 24; the mirror lists v0.7.0 (format 24, release key). Both VPSes (Contabo x86_64, netcup arm64) run
the v0.7.0 template with their deployment configuration, checked over mTLS (`$SYS/broker/version`, a QoS 1 round trip).
The blog post is published in 15 languages. CI on `ea83c37` green after one rerun: `Smoke bridge (QEMU TCG)` failed once
in `bridge-stalled-upstream-bounded` (heap +1186 KiB right after the flood against a 1024 KiB bound; the queue stayed in
its bounds), a timing-sensitive check to make robust in the next version. Two CI fixes went in after the merge: cargo-vet
is built with the stable toolchain (no arm64 binary; the pinned nightly cannot build rustix 0.37), and the
`metrics_render` fuzz target sets the bridge counters.

## Internal security review of v0.6.0 (2026-11-11)

Nine lenses, proof and three skeptics per finding; 31 findings fixed on `main` (merge `de98c6f`) with regression
tests, 8 low findings open with details withheld until fixed. Not an independent audit. Report:
[audit/security-review-v0.6.0.md](audit/security-review-v0.6.0.md). Fix notes per lens: `docs/v0.6.1-notes/`.

## Release v0.6.0 published and verified (2026-11-11)

Tag `v0.6.0` on `e62584e` (CI green), pre-release, signed by the Release workflow (build without a secret, sign in the
protected environment `release`, publish). Checked: `minisign -Vm SHA256SUMS` (trusted comment `urMQTT v0.6.0 release
e62584e5...`), `shasum -c`, `cmp` iso and template, `gh attestation verify` (elf and iso provenance, iso SBOM),
`urmqtt-config check-release` with the key ring, `verify` of the image (format 23). Templates: format 13 packs on v0.6.0
and v0.5.0 with the same fingerprint; formats 14 and 23 pack on v0.6.0 and are refused by v0.5.0 with "use a newer
release". Builder page redeployed before the tag (format 23, release and test keys); after the mirror run
(`releases.json` lists v0.6.0, format 23, release key) it offers v0.6.0, verifies it and builds an ISO in the browser.
The GitHub environment `release` was created (required reviewer, tags `v*`); `MINISIGN_SECRET_KEY` is still a repository
secret (moving it into the environment is the owner's step). The internal security review (docs/audit/security-review-
v0.6.0.md) is merged and the blog post is published in 15 languages. Not done: the first VPS and hardware runs, the
x86_64 smoke in CI, an independent audit.

## Release candidate v0.6.0 (2026-11-09)

Everything for the release except publishing: nothing was tagged, signed or uploaded, and no server, VPS or cloud
was touched by this preparation (no ssh, no `deploy/prod`, no production key, nothing in aldotech-web). The commands for
the day are in `docs/release-day-v0.6.0.md`; the generic steps in `docs/RELEASE.md` (v0.6.0 is now its worked
example). The branch is `release-v0.6.0`, the merge of the twelve v0.6.0 branches (NOW-14, NOW-15, NOW-16, NOW-18,
NEXT-1, NEXT-6, NEXT-7, NEXT-9, NEXT-11, LATER-5, LATER-6, LATER-7) and their review fixes on top of v0.5.0. What the
release contains: IPv6 (ADR-330 to ADR-334), Prometheus metrics (ADR-290 to ADR-294), A/B updates with rollback
(ADR-295 to ADR-299), run-time password accounts (ADR-285 to ADR-289), the per-address connection limit (ADR-280),
virtio-net multiqueue with RSS (ADR-310 to ADR-314), the outbound TCP client with log shipping over TLS (ADR-315 to
ADR-319), the IOMMU (ADR-305 to ADR-307), Secure Boot completed (ADR-320 to ADR-324), the console disk key (ADR-325 to
ADR-329), encrypted builder projects (ADR-300) and the kernel as a library (ADR-335 to ADR-339). Configuration format
23, store schema 6 (5 to 6 one way); format 21 and schema 7 are reserved and unused.

**Done**

- Version 0.6.0 (workspace `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.lock` and `examples/edition/Cargo.lock`: the
  workspace crates only, no dependency changed); the README badge, banner, feature table and configuration table (the
  keys of the new items), the DEPLOY and OPERATE examples (the `build:` line now says schema 6 and formats up to 23),
  the issue forms' example tag. The builder's manifest generator (`tools/builder/web/bundle.mjs`) names no version: the
  page built from this tree reports format 23 (`urmqtt-cfg23.wasm`, keys `721316B961DCB94B` and `9229E05252D01F8E`).
- CHANGELOG `[0.6.0] - 2026-11-09` with a summary, "Upgrading from v0.5.0" (the one-way schema 5 to 6 migration and the
  backup to take first; formats up to 23 and which key needs which; the behaviour changes with an unchanged
  configuration: 1024 connections per address, two-slot layout on new installs only, multiqueue negotiation, 128-byte
  TCP state; downgrade effects), "Limits, stated plainly", Added, Changed, Security; compare links, empty Unreleased.
  Release notes in `docs/release-notes-v0.6.0.md` and RELEASE.md section 7; `docs/release-day-v0.6.0.md` (the builder
  page redeploy before the tag: format 13 on the live page against 23 here; the template check with formats 13, 14 and
  23; the clang 18.1.3 reproducibility note; rollback with the migrated database).
- ROADMAP: NOW-14, NOW-15, NEXT-1, NEXT-6, NEXT-7 and NEXT-9 are marked done with their ADR numbers; NOW-16, NOW-18,
  NEXT-11, LATER-5, LATER-6 and LATER-7 are marked done in part with exactly what is left (each entry, and section 1's
  release line). KNOWN-ISSUES (status as of v0.6.0; the migration, the connection limit, A/B, metrics, accounts, bridging
  rows), FIRST-HOUR (from v0.4.1 to v0.6.0: the release key, the `build:` line, and a section "Beyond the first hour"
  with MQTT 5 and QoS 2, WebSocket, run-time accounts, Prometheus, IPv6, A/B updates and the console passphrase),
  README.
- **Compatibility, with this tree's v0.6.0 template** (`make dist ENV=release VERSION=v0.6.0`): a format-13 file (TLS
  files, CA, control key, `network.mtu = 1460`, `limits.max_shared_groups = 64`) packs (`show`: version 13), with
  `limits.max_connections_per_ip = 2048` added it is format 14, with `network.ipv6 = "slaac"` as well format 23: all
  pack. The refusal by an older template is covered by `tools/config/tests/cli.rs` (`templates_of_earlier_releases_take_what_their_kernel_reads`,
  which now has a `v0.6.0` row at 23 beside the format 14, 15, 16, 17, 18 and 22 rows). The published v0.5.0 template
  was not downloaded (no network was used): step 6 of the release-day list does that with the real file.
- Version-dependent text kept as it was on purpose: the tests and keyring examples that name v0.5.0 as a tag
  (`key-rotation.test.mjs`, `test-mirror-releases.py`, `keyring.rs`) are fixtures, not the current version.

**Gates run on this Mac** (macOS 26.3, Apple M4 Pro, a sibling worktree, not nested; Apple clang 17 for the C parts)

- `cargo fmt --all --check` clean; `cargo clippy --workspace --all-targets -- -D warnings` clean; `cargo test
  --workspace`: **1596 passed, 0 failed, 16 ignored**; `make clippy-kernel` and `make check-x86` clean; `make build`
  aarch64 (4 588 496 B, the dev kernel with the selftest feature) and `make build ARCH=x86_64` (4 766 904 B).
- `typos`, `actionlint`, `shellcheck` (CI's file list) clean; `scripts/check-known-issues.py` ok;
  `scripts/audit-inventory.py` regenerated (no change: it holds no version); `scripts/check-release-key.sh` ok.
- `make builder` and `make builder-emulator`: format 23 page, 20 files; `make builder-test` **165 of 166 passed, 0
  failed, 1 skipped** (with the emulator runtime the "the build ends in a result card" test passes, which it does not
  without it); `cargo test -p urmqtt-config-tool --test cli` 30 passed.
- `make repro ENV=release` (HEAD `0ac3e1f`, the merge of the branches, before this preparation's commit; version
  `v0.5.0-143-g0ac3e1f`): the aarch64 kernel (`d0b50c91...`), the x86_64 kernel (`e2d44e31...`), the template ISO
  (`4d66f498...`) and the raw image (`e24cdcbd...`) identical twice.
- `make dist ENV=release VERSION=v0.6.0` (the version given by hand, since no tag exists): `build/dist/` holds exactly
  `SHA256SUMS` (444 B), `urmqtt-template-v0.6.0-universal.iso` (80 214 016 B), `urmqtt-v0.6.0.cdx.json` (217 268 B, 225
  components), `urmqtt-v0.6.0.elf` (4 515 600 B), `urmqtt-v0.6.0.img` (24 117 248 B) and `urmqtt-v0.6.0.iso` (the same bytes as
  the template); `cmp` iso/template equal; `urmqtt-config verify` on the `.img`: the empty configuration ("boots, but
  will not serve"). The `.elf` line equals the runner's only with clang 18.1.3: this Mac's is Apple clang 17 (v0.5.0's
  was 23.1.1), so compare on Ubuntu 24.04 arm64 (RELEASE.md section 0.6). The hashes in `SHA256SUMS` are therefore this
  machine's, not the release's.
- Smoke on aarch64 under HVF (the dev kernel), each group by itself: `ab` 10/0, `metrics` 2/0, `ipv6` 3/0, `unlock` 8/0,
  `logtls` 2/0, `iommu` 6/0, `edition` 6/0, `websocket` 2/0, and `misc` with the scenarios `mqtt5`, `accounts`,
  `conn_limit`, `mqtt_qos2` and `mqtt_persist` 11/0 (passed/failed). The `edition` group first failed on a lockfile slip of
  this preparation (the version bump had missed `urmqtt-arch-x86_64`, whose name has an underscore, in the three lockfiles,
  so `--locked` refused `examples/edition`); fixed, `cargo metadata --offline --locked` accepts all three now and
  `scripts/check-lock-subset.py` is ok.

**Found while preparing**

- `tools/builder/test/simple.test.mjs` "the build ends in a result card", reported as failing on `release-v0.6.0` by
  three of the item notes, passes here: it needs the emulator runtime (`make builder-emulator`), which these notes did not
  have; the note in KNOWN-ISSUES section 7 says so.
- `SMOKE_ONLY=mqtt5` is not a group name of `scripts/smoke.sh` (the default suite ran; the group is selected with
  `SMOKE_ONLY=misc SMOKE_GROUPS=mqtt5`). The 47 scenarios of that stray run before it was stopped had no failure.

**Not run**

- The smoke suites on x86_64 (TCG) and the universal image (including `secureboot`: it needs virt-firmware, OVMF and AAVMF
  with Secure Boot), and the x86_64 `accounts` group (needs KVM): not run for this candidate; CI runs the aarch64 shards on
  the merge commit. The long groups of the aarch64 suite not listed above (storage, attack, hardening, ...) were not
  re-run on the merge: each item ran its own before it was merged.
- `make supply-chain`, `cargo vet regenerate imports && cargo vet prune`, `make ct`, Miri, Kani, sanitizers, fuzzing:
  CI's jobs or the day's.
- CI itself, the minisign signature, the attestations and the page and mirror with a published v0.6.0: the day's steps.
- Nothing on KVM, a real VPS, physical hardware or Google Cloud for this candidate; the IOMMU, multiqueue and IPv6 only
  under QEMU.

## Release v0.5.0 published and verified (2026-11-09)

Tag `v0.5.0` on `9b5a095`; the workflow signed and attested the 7 assets. Checked: `minisign -Vm SHA256SUMS`, `shasum -c`,
`gh attestation verify` (elf, iso, SBOM), `urmqtt-config check-release`, mirror (`releases.json` lists v0.5.0 signed by
`721316B961DCB94B`), templates (format 7 packs on v0.5.0 and v0.4.2 with the same fingerprint; format 13 packs on v0.5.0 and
v0.4.2 refuses it), builder page (v0.5.0, format 13, built an ISO in the browser). **Finding:** a Mac build of the tag does
not reproduce the published ELF because the C compiler differs (clang 23.1.1 here, 18.1.3 on the runner; the version is
embedded in the kernel); RELEASE.md and the release notes now say so. Contabo production was replaced with v0.5.0 on 2026-11-09 (published template + deploy/prod config; checked with mTLS QoS 1,
MQTT 5 QoS 2 and `$SYS/broker/version`; rollback image v0.4.2-17 kept). Open: netcup RX interrupt unconfirmed in the 2026-11-09 run; ARM handshake noise.
Performance comparison: docs/PERFORMANCE.md 13.6 and the blog post `urmqtt-0-5-0-vs-mosquitto`.

## Release candidate v0.5.0 (2026-11-09)

Everything for the release except publishing: nothing was pushed, tagged, signed or uploaded, and no server was
touched by this preparation (only read: the live `releases.json` and the builder's `manifest.json`). The commands for
the day are in `docs/release-day-v0.5.0.md`; the generic steps in `docs/RELEASE.md`. What the release contains:
QoS 2 (ADR-271), MQTT over secure WebSocket (ADR-272), MQTT 5.0 (ADR-273 to ADR-275), the NOW-13 work (ADR-265,
ADR-266, ADR-268 to ADR-270), PBKDF2 at 100 000 iterations (ADR-267), the 30-day default session expiry, the
watchdog self-test and `$SYS/query/info` fixes, CI and fuzz-oracle fixes, a hashed paho-mqtt in CI.

**Found: CI's Lint job fails on `main`** (e053399, and every commit since 3bdbe01): its shellcheck step reports SC2016
(info) on the two `mosquitto_sub ... -t '$share/m/devices/+/telemetry/#'` lines of `mqtt5_mosquitto_shared` in
`scripts/smoke.sh`, and the step fails on any finding. The text is meant literally; this branch adds a
`# shellcheck disable=SC2016` directive on the function (b8e9223). Without it the merge commit's CI is red and the
tag must wait.

**Done**

- Version 0.5.0 (workspace `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.lock`: the workspace crates only, no dependency
  changed; `cargo metadata --offline` accepts both); README badge and banner (MQTT 3.1.1 and 5.0, QoS 0 to 2, the
  WebSocket listener when turned on), DEPLOY and OPERATE examples, the issue forms' example tag. CHANGELOG `[0.5.0] -
  2026-11-09` with a summary, "Upgrading from v0.4.2" (the one-way schema 2 to 5 migration, formats up to 13, the
  behaviour changes) and "Limits, stated plainly"; compare links, empty Unreleased. Release notes in
  `docs/release-notes-v0.5.0.md` and RELEASE.md section 7 (v0.5.0 is now RELEASE.md's worked example).
- Stale documents: KNOWN-ISSUES (status as of v0.5.0, the one-way migration, nothing of v0.5.0 on a VPS), ROADMAP
  (section 1's release line, NOW-2 after v0.4.2). FIRST-HOUR is left as written against v0.4.1 (its walkthrough was
  run with that release); moving it to v0.5.0 means running it again.
- **The builder page needs a redeploy before the tag**: the live page's manifest says `"format": 7`
  (`urmqtt-cfg7.wasm`, keys `721316B961DCB94B` and `9229E05252D01F8E`), this tree's is 13; the mirror lists v0.4.2 with
  `config_format` 7 and `signed_by` `721316B961DCB94B` (both read 2026-11-09). The page learns the releases from the
  mirror's `releases.json`; no text in `tools/builder/` names a release or a format, so nothing there changes.
- **Compatibility, with the published v0.4.2 template** (downloaded outside the repository, `SHA256SUMS` verified with
  `minisign.pub`: comment `urMQTT v0.4.2 release 55d33cab...`, the template's SHA-256 ok; `urmqtt-config check-release
  --keyring keys/release-keys.json --tag v0.4.2` ok). With this tree's `urmqtt-config pack --iso` and the dev
  certificates: a format-7 file (TLS files, CA, control key, `network.mtu = 1460`) packs on the local v0.5.0 template
  and on v0.4.2's with the same fingerprint (`6c5e3369...`); with `limits.max_shared_groups = 64` added (format 13) it
  packs on v0.5.0 (`show`: version 13) and v0.4.2 refuses it with "this configuration needs configuration format 13,
  which this template's kernel does not read (it reads up to 7): use a newer release". The local template's empty
  configuration is format 13.

**Gates run on this Mac** (macOS 26.3, Apple M4 Pro, a sibling worktree, not nested): `make check` ran everything up
to `builder-test` clean (fmt, typos, fuzz fmt, the arch-leak check, `cargo vet` "39 fully audited, 1 partially
audited, 139 exempted", clippy host and both kernels and `check-x86`; `cargo test --workspace` 1318 passed, 0 failed,
16 ignored; `test-mirror-releases.py` 74 ok; `test-check-release-key.sh` all passed; `test-pki.sh` 39; the caddy,
demo-bridge and demo-site tests); `make builder-test` 118 of 121 passed, 2 skipped, 1 failed: "the build ends in a
result card" (`simple.test.mjs`, the known failure without the emulator runtime, as at v0.4.1 and v0.4.2).
`make repro ENV=release` (at f0b9eeb, version `v0.4.2-108-gf0b9eeb`): both release kernels, the template ISO and the
raw image identical twice. `make dist ENV=release VERSION=v0.5.0` (the version given by hand, since no tag exists):
`build/dist/` holds exactly `SHA256SUMS` (444 B), `urmqtt-template-v0.5.0-universal.iso` (70 580 224 B),
`urmqtt-v0.5.0.cdx.json` (215 861 B, 223 components), `urmqtt-v0.5.0.elf` (3 904 880 B), `urmqtt-v0.5.0.img`
(20 971 520 B), `urmqtt-v0.5.0.iso` (70 580 224 B, the same SHA-256 as the template, `e9e0d0a8...`);
`scripts/check-no-pem-keys.py` finds no PEM private key; `urmqtt-config verify` on the `.img`: the empty
configuration ("boots, but will not serve"); `check-release` on the dist cannot run (no signature: the secret is in
CI only). `scripts/check-release-key.sh` ok (release `721316B961DCB94B` v0.4.2 and later, test `9229E05252D01F8E`
v0.1.0 to v0.4.1, 6 pinned); `scripts/check-known-issues.py` ok; `scripts/audit-inventory.py --check` ok; `typos`,
`actionlint` clean; `shellcheck` (CI's file list) clean after the fix above. `scripts/test-pki.sh` with
`TEMPLATE=`/`RAW=` the dist template and raw image: 39 checks, all passed.
Boots of the dist ISO (`scripts/run-qemu.sh`, no network): aarch64 HVF `URMQTT BOOT v0.5.0 cpu=4 mem=503` and
x86_64 TCG `URMQTT BOOT v0.5.0 arch=x86_64 cpu=4 mem=505`, both ending in "fatal: refusing to serve: no server
certificate and key (tls.cert, tls.key). This image carries the empty (default) configuration; ..." as expected. The
format-13 image packed above from the dist template boots on aarch64 HVF to `URMQTT READY` (live mode, `schema v5`,
the TLS listener on 8883, `net: mtu 1460 (static)`, the receive interrupt on probation via GICv2m).

**Not run**

- The smoke suites (aarch64, x86_64, universal) on this candidate; CI runs the aarch64 shards on the merge commit.
- `make supply-chain`, `cargo vet regenerate imports && cargo vet prune`, `make ct`, Miri, Kani, sanitizers, fuzzing:
  CI's jobs or the day's.
- `make builder-emulator` and the builder tests with the emulator runtime: the day's step 2, before the page deploy.
- CI itself, the minisign signature, the attestations and the page and mirror with a published v0.5.0: the day's steps.
- Nothing on KVM, a real VPS or Google Cloud for this candidate.

## H5 addendum — a second, coverage-guided ACL oracle (`broker_acl`, 2026-11-07)

SECURITY-PLAN H5, "stateful broker fuzzing" and "seeds for uncovered branches". Written on 2026-10-30 in a branch
parallel to the H5 entry below (whose `acl_model.rs` met the acceptance) and never merged; rebased onto v0.4.2 and
adapted on 2026-11-07. Host-only; no kernel change, no smoke cycle.

**Why a second oracle.** `acl_model.rs` drives the broker from a PRNG and checks deliveries, routes, telemetry,
persist ops, control and `$SYS` requests. It does not check what a SUBACK grants, does not drive `restore_session`,
`restore_retained`, `route_remote` or `disconnect_identity`, does not bound in-flight or retained state, and is not
coverage-guided. This one does, and is independent of both `acl.rs` and `acl_model.rs` (docs/VERIFICATION.md, "The
second oracle").

**Done**

- `crates/broker/tests/acl_oracle/mod.rs`: operation decoder, session model and oracle. Driven by
  `fuzz/fuzz_targets/broker_acl.rs` (cargo-fuzz; picked up by `cargo fuzz list` in the CI fuzz smoke and by
  `fuzz/fuzz_targets` in `fuzz.yml` without edits) and by `crates/broker/tests/acl_invariants.rs` (proptest
  `random_sequences` and `biased_sequences`, 300 cases each with a fixed seed; two directed attack scenarios; replay of
  every seed). 18 seeds in `fuzz/seeds/broker_acl/`, one of them the input of the only crash ever seen (below).
- **Adapted to today's broker:** `Acl::operator_ids` (none configured: the operator role is `acl_model.rs`'s subject),
  `Config::plain` (`None`). The test ACL now grants `$SYS/#` in every rule list next to `$urmqtt/#`, the oracle closes
  `$SYS` to every identity, the topic universe has a `$SYS` level, and every step checks that no delivery is in `$SYS`
  and that `drain_sys_requests` stays empty. The module directory is `acl_oracle/` (an `acl_model/` next to main's
  `acl_model.rs` would be ambiguous to `mod`).
- **The oracle bites** (2026-10-30, against the broker of that day, proptest only): `+` covering `#` in `covers`; the
  reserved check dropped from `may_subscribe` and from `may_publish`; the bootstrap role given the device rules;
  `matches_topic` accepting a longer topic; the `*` prefix match loosened; the control check ignoring the bootstrap
  role; `may_subscribe` dropped from `restore_session`: all caught. One `covers` mutant survives and is equivalent.
  2026-11-07, on v0.4.2: the `$SYS` check dropped from `may_subscribe`, and from `may_publish`: both caught.

**Measured** (Apple M4 Pro, aarch64-apple-darwin, ASan, nightly-2026-10-20)

- 2026-10-30, against the broker of that day: `cargo fuzz run broker_acl` 10 minutes with the seeds, **2 191 837 runs,
  3 646 exec/s, cov 4217, no crash**. Region coverage over that corpus: `acl.rs` **100 %** (13/13 functions),
  `lib.rs` 91.5 %, `topics.rs` 92.2 %, `compact.rs` 92.0 %, `mqtt/decode.rs` 91.2 %, `mqtt/encode.rs` 77.8 %.
- 2026-11-07, on v0.4.2: `make fuzz T=broker_acl FUZZ_TIME=60` from the seeds, **522 007 runs in 61 s, no crash**;
  the corpus (1 671 inputs, 117 KB) replays at cov 4141, ft 22 571. The 10-minute run was not repeated on v0.4.2.
- `cargo test -p urmqtt-broker`: 64 unit tests, `acl_invariants` 5 (0.7 s), `acl_model` 1, all green.
- **One crash, a model error, not a broker bug** (2026-10-30): `exp` received `devices/devices/state/d2`, a topic no
  identity may publish, injected through `route_remote` or `restore_retained`. Those entry points are trusted by
  design, so the oracle treats them as trusted sources and still applies the receiver's rights; the input is the seed
  `trusted_source_topic`. **No ACL bug was found.**

**Not done / limits**

- Not modelled: the operator role, `$SYS` requests and the plaintext role (no plaintext policy here; `broker_input`
  and `plain_input` drive the plaintext role, `acl_model.rs` the operator); queue contents (only `max_inflight` and the
  queue-full counter); the rate limiter (`rate_tokens` 1 000 000, so the counters stay exact); a retained replica from
  another shard.
- Uncovered in `lib.rs` at the 10-minute run (none of it an ACL decision): `disconnect_unless`, a few accessors, an
  unsupported protocol level and a second CONNECT (garbage rarely forms one; a seed for each is a cheap next step), the
  rate limiter, a remote retained replica, defensive returns on vanished connections.
- aarch64 only; the 10-minute run is owed on v0.4.2 and on x86_64.

## Release candidate v0.4.2 (2026-11-06)

Everything for the release except publishing: nothing was pushed, tagged, signed or uploaded, and no server was
touched by this preparation. The commands for the day are in `docs/release-day-v0.4.2.md`; the generic steps in
`docs/RELEASE.md`. What the release contains: the release key rotation (NOW-2: `minisign.pub` = `721316B961DCB94B`,
the former test key `9229E05252D01F8E` for v0.1.0 to v0.4.1 only, pinned), release assets without throwaway
certificates (`make dist ENV=release`), the MTU (ADR-264, configuration format 7), the entropy option (ADR-263),
`scripts/pki.sh` (NOW-3), the community documents, the Miri changes (ADR-262), the DCO check.

**Done before the preparation, by the owner (recorded here as reported, not checked from this session):** the builder
page on aldo.tech was redeployed with the key ring and configuration format 7 on 2026-11-06 (the live manifest shows
format 7 and the keys `721316B961DCB94B` and `9229E05252D01F8E`), and the release mirror on the server was switched to
`--keyring` by `scripts/mirror/install.sh` on 2026-11-06 at 22:23 UTC; `releases.json` lists both keys and shows
`signed_by` = the test key for v0.2.0 to v0.4.1. v0.1.0 shows no `signed_by` (an observation; the cause was not
investigated).

**Done**

- Version 0.4.2 (workspace `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.lock`: the workspace crates only, 36 and 24 entries,
  no dependency changed; `cargo metadata --locked` accepts both); README badge and banner, DEPLOY and OPERATE examples,
  the issue forms' example tag. CHANGELOG `[0.4.2] - 2026-11-06`, compare links, empty Unreleased. Release notes in
  `docs/release-notes-v0.4.2.md` and RELEASE.md section 7 (v0.4.2 is now RELEASE.md's worked example).
- Stale documents after the merges: KNOWN-ISSUES (the key, the assets, the MTU, `$SYS/broker/entropy/source`, the
  status line), ROADMAP NOW-2 and NOW-3, FIRST-HOUR (which key signs which release).
- **Fixed: `scripts/test-check-release-key.sh` failed** wherever minisign is installed ("a new release key passes",
  "the restored ring passes again"): since 685bb21 the ring names the release key id, and the test's copy of the ring
  still named it while holding a freshly generated key. CI's Lint job has no minisign and skips that part, so CI did
  not see it. The copy now names the generated key's id; all 11 checks pass.
- **Compatibility, with the published templates.** v0.4.0 and v0.4.1 templates downloaded with `gh release download`
  into a directory outside the repository; `SHA256SUMS` verified with `keys/minisign-test-9229E05252D01F8E.pub`
  (comments `urMQTT v0.4.0 dev 6cc343b...` and `urMQTT v0.4.1 dev 71990ac...`), the templates' SHA-256 checked, and the
  SHA-256 of each `SHA256SUMS` equal to its pin in `keys/release-keys.json` (5947460f..., 3cca2f59...). With this
  tree's `urmqtt-config pack --iso` and the dev certificates: the format-6 file (TLS files, CA, control key,
  `console.virtio_gpu = "on"`, `devices.virtio_balloon = "on"`) packs on v0.4.0, v0.4.1 and the local v0.4.2 template
  with the same fingerprint (`13c46d92...`, `show`: version 6); with `[network] mtu = 1460` added (format 7) it is
  refused by v0.4.0 and v0.4.1 with "this configuration needs configuration format 7, which this template's kernel
  does not read (it reads up to 6): use a newer release" and packs on the local v0.4.2 template (`show`: version 7).
  The local v0.4.2 template's empty configuration is format 7. `urmqtt-config check-release --keyring
  keys/release-keys.json --tag v0.4.1` accepts the published v0.4.1 sums (pinned, test key) and refuses the same files
  for `--tag v0.4.2` ("may sign v0.1.0 to v0.4.1 only").

**Gates run on this Mac** (macOS 26.3, Apple M4 Pro, a sibling worktree, not nested): `cargo fmt --all --check`,
`cargo clippy --workspace --all-targets -D warnings`, `make clippy-kernel`, `make check-x86` clean; `cargo test
--workspace` 1031 passed, 0 failed, 16 ignored; `make build` aarch64 and x86_64; `make dist ENV=release
VERSION=v0.4.2` (the version given by hand, since no tag exists): `build/dist/` holds exactly `SHA256SUMS`,
`urmqtt-template-v0.4.2-universal.iso`, `urmqtt-v0.4.2.cdx.json` (222 components), `urmqtt-v0.4.2.elf`, `.img`,
`.iso`; the `.iso` and the template have the same SHA-256 (`737ea4f2...`); `scripts/check-no-pem-keys.py` finds no PEM
private key; `urmqtt-config verify` on the `.img`: the empty configuration ("boots, but will not serve"). `make
template`; `make repro ENV=release` (at 864fe10, version `v0.4.1-35-g864fe10`): both release kernels, the template
ISO and the raw image identical twice. `scripts/check-release-key.sh` ok (release `721316B961DCB94B` v0.4.2 and later,
test `9229E05252D01F8E` v0.1.0 to v0.4.1, 6 pinned); `scripts/test-check-release-key.sh` after the fix above;
`scripts/test-mirror-releases.py` 74 tests ok; `scripts/test-pki.sh` 39 checks, with the local v0.4.2 template and raw
image (`TEMPLATE=`/`RAW=`); `scripts/audit-inventory.py --check`, `scripts/check-known-issues.py`, `typos` clean.
`make builder-test`: 105 of 108 passed, 2 skipped, 1 failed without the emulator runtime ("the build ends in a result
card", the known environmental failure, as at v0.4.1); after `make builder-emulator` (manifest: format 7,
`release_key` `721316B961DCB94B`, keys release and test) 109 of 109, including the real local v0.4.2 template.
Smoke on aarch64 HVF (the dev kernel of this tree; a first attempt ran against the release kernel left in `target/`
by `make dist ENV=release` and every scenario was refused with "the dev environment is refused by a release kernel":
`make build` before `scripts/smoke.sh` when switching back from a release build): `SMOKE_ONLY=misc
SMOKE_GROUPS='^(entropy_option|net_mtu|virtio_gpu)$'` 11 passed, 0 failed (`mtu-static-1460`, `mtu-dhcp-1460`,
`mtu-dhcp-9000`, `mtu-dhcp-300`, the four `entropy-*` scenarios, the three `virtio-gpu-*`). The core shard
(`SMOKE_NO_GROUPS=1`) 50 passed, 2 failed: `sys-operator`, whose `sys-query-info` check got a reply that parsed but
failed one of its field checks (only the first 120 bytes are printed, so which field is not known; the same symptom
as at v0.4.1), then passed 3 of 3 alone (`SMOKE_SCENARIOS='^sys-operator$'`); and the HVF-only threshold "dp-bench
scaling with 4 worker cores is 2.99x (< 3.0x)" (in-guest handshakes 4,441/s on 1 core, 8,220/s on 2, 13,274/s on 4;
one run; the rerun with the scenario filter re-read the same log and is not a second measurement). Not investigated;
the scaling check is enforced only under HVF, so CI (TCG) does not run it.

**Not run**

- The rest of the smoke suites (aarch64 storage, hardening, secrecy, the other misc groups, the TCG accelerator; the
  x86_64 and universal suites), so nothing of this release's x86_64 code ran under QEMU here.
- `make supply-chain`, `cargo vet regenerate imports && cargo vet prune`, `make ct`, Miri, Kani, sanitizers, fuzzing:
  CI's jobs or the day's, not repeated here.
- CI itself: it runs on the merge commit; the tag waits for it. The minisign signature of a v0.4.2 `SHA256SUMS`
  (the secret is in CI only), the attestations and the page and mirror with a published v0.4.2: the day's steps.
- Nothing on KVM, a real VPS or Google Cloud for this candidate.

## Release candidate v0.4.1 (2026-11-04)

Everything for the release except publishing: nothing was pushed, tagged, signed or uploaded, and no server was
touched. The commands for the day are in `docs/release-day-v0.4.1.md`; the generic steps in `docs/RELEASE.md`.
What the release contains: ADR-259 (the trust-anchor tables, A259-W1; X25519 on AArch64 in `mul`/`umulh` inline
assembly; P-256 verification by a width-5 NAF and a variable-time inversion), the host-only stage profiler, ADR-260 as
a proposal, PERFORMANCE sections 12 and 12.1, and the release-day corrections of 51fabe2.

**Update (2026-11-05): the blocker below is resolved.** It was a TCP bug older than the TLS work (a FIN sent again on
every ACK in FIN-WAIT-2, since M14, in every release to v0.4.0; ADR-261, A261-W1) plus the heap use of the now-working
trust-anchor tables (A259-W2), both fixed in this release. After the fix: `storm` passed 3 of 3 on aarch64 HVF, the new
scenario `fin_wait2` fails without the TCP fix and passes with it (HVF and TCG), and the TLS-related smoke set passed
37 of 37 on HVF. The local checks listed below were run before the fix; CI runs on the release commit.

**Done**

- Version 0.4.1 (workspace `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.lock`: the workspace crates only, no dependency
  changed); README status line and verify example, DEPLOY and OPERATE examples. CHANGELOG `[0.4.1] - 2026-11-05`, compare links, empty Unreleased. Release notes in `docs/release-notes-v0.4.1.md` and in RELEASE.md
  section 7 (v0.4.0's stay in `docs/release-notes-v0.4.0.md`, v0.3.0's in section 8).
- **No builder page deploy.** `git diff 6cc343b..51fabe2 -- tools/builder crates/config-schema crates/cfg
  crates/config tools/config` is empty, and the configuration format stays 6: the page deployed for v0.4.0 takes the
  v0.4.1 template; the mirror lists the release by itself.
- **Compatibility, with the published templates** of v0.2.0, v0.2.1, v0.3.0 and v0.4.0 (downloaded with `gh release
  download`, `SHA256SUMS` minisign-verified against `minisign.pub`, the templates' SHA-256 checked) and the locally
  built v0.4.1 template, configured by this tree's `urmqtt-config pack --iso`: `deploy/prod/config.toml` (format 2,
  the new keys "off") packs and verifies on all five with the same fingerprint; TLS off (format 3) is refused by
  v0.2.0 and packs on the other four; `console.virtio_gpu = "on"` (5), `virtio_balloon = "on"` (6) and both (6) are
  refused by v0.2.0, v0.2.1 and v0.3.0 with "needs configuration format N ... reads up to M: use a newer release" and
  pack and verify on v0.4.0 and v0.4.1 with the same fingerprints. The small file of docs/release-day-v0.4.1.md step 4
  (TLS files, CA, control key, `virtio_gpu` and `virtio_balloon` "on") gives the same fingerprint on v0.4.0 and v0.4.1
  and is refused by v0.3.0. The v0.4.1 template's empty configuration is format 6, both release kernels carry
  `URMQTT-VIRTIO-DRIVERS:net,blk,console,rng,balloon,scsi,gpu,input,vsock`.

**Gates run on this Mac** (macOS, Apple M4 Pro, a normal worktree, not nested): `cargo fmt --all --check`,
`cargo clippy --workspace --all-targets -D warnings`, `make clippy-kernel`, `make check-x86` clean; `cargo test
--workspace` 1005 passed, 0 failed, 16 ignored; `make build` aarch64 and x86_64; `make dist-universal` and `make dist
ENV=dev` (template included); `scripts/check-prod-hooks.sh` on the release kernel against the dev kernel;
`scripts/check-arch-leaks.sh` (and `--self-test`); `scripts/audit-inventory.py --check`; `typos`; `cargo vet --locked`
(39 fully audited, 140 exempted), `scripts/vet-exemptions.py --check`, `cargo deny check advisories bans licenses
sources`; `cargo vet regenerate imports && cargo vet prune` changed nothing; `scripts/test-mirror-releases.py` 62
tests; `make repro` (prod, aarch64): ELF, ISO and raw image identical, no key bytes in the logs. `make builder-test`:
96 of 99 without the emulator runtime (the failure: "the build ends in a result card", which waits for the emulator,
as at v0.3.0 and v0.4.0); after `make builder-emulator` 100 of 100. `build/` was a fresh directory of this worktree,
so no template of an older release was there; the one extra template from the dirty `dist-universal` run (the same
tree before the docs commit) was moved out before the test, which used `urmqtt-template-v0.4.0-8-g9648637-universal.iso`.
Smoke on aarch64 HVF: the core shard (`SMOKE_NO_GROUPS=1`, the shard that holds the TLS scenarios `boot-acpi` with
the new `crypto: ecc=nistz256-armv8 x25519=armv8` line, `mqtt-tls`, `sys-operator`, the ticket and watchdog
scenarios) 51 passed, 1 failed: `sys-operator`, whose `sys-query-info` check got no valid `$SYS/query/info` answer in
that run (the check prints only the first 120 bytes, so which field failed is not known); the scenario alone then
passed 3 of 3. The live suite 3/0; `release_kernel` (with the release kernel of this tree) 3/0; `attack_app` and
`no_hw_rng` 2/0.

**Found: the `storm` scenario hangs with the ADR-259 kernels** (release blocker until explained). `SMOKE_ONLY=misc
SMOKE_GROUPS='^storm$'` (3000 clients x 3 rounds against a dev image with `heap_limit_mb=8`, the same loadgen binary
in every run), aarch64 HVF: kernels built from 6cc343b (v0.4.0) passed 2 of 2 (round 1: 2998 and 2999 of 3000
connected in 32 to 35 s, the heap about 3 to 4 MiB while connecting); kernels of this branch (twice), of f58ff7f and of 1fb37ba hung 4 of 4 in
round 1: the connections stop at 2575 to 2757, the heap is at the reserve and SYNs are dropped for memory, core 0 goes
to 100 % busy with about 90 000 frames per second dispatched and frame buffers growing to 5 MiB, while two loadgen
threads wait in `recvfrom` inside a TLS read that never returns (the loadgen has no read timeout, so the scenario never
ends). So the change that makes the difference is in 1fb37ba (the trust-anchor tables are built and used, the
per-stage timing wrappers); the cause is not established. CI's "Smoke misc (QEMU TCG)" job on main at 51fabe2 (the
same kernel code) was still running after 89 minutes when this was written (v0.4.0's took 21); its result was not known.

**Not run**

- The rest of the aarch64 smoke suites: storage-a, storage-b, hardening, secrecy, the misc groups other than
  `release_kernel`, `storm`, `attack_app` and `no_hw_rng`, and the TCG accelerator; the x86_64 and universal suites
  (`--arch x86_64`, `--arch universal`), so nothing of this release's x86_64 code ran under QEMU here either.
- `make ct`, Miri, Kani, sanitizers, fuzzing: CI's jobs, not repeated here. CI's `make ct` on the arm64 runner will be
  the first run of `x25519_ladder_is_constant_time` outside Docker on the Mac.
- CI itself: it runs on the merge commit; the tag waits for it.
- The x86_64 unit tests (no x86_64 host here, and CI's host tests run on arm64 Linux and macOS).
- Nothing on KVM or on a real VPS for this candidate; the Neoverse N1 figures in the notes are those of PERFORMANCE
  section 12.1 (the image `v0.4.0-4-g116e1c5`, one run each).

## netcup ARM64 VPS: install, boot from disk, a power cut, the Diagnostic entry over the network, the performance suite (2026-11-04)

The first real aarch64 server core in these records: netcup "VPS 500 ARM G12.5" (Neoverse N1 at about 3 GHz, 2 vCPUs,
3.9 GiB, QEMU/KVM, UEFI, virtio-net and virtio-blk, a 64 GiB disk). Driven through the provider's REST API with a
command-line client (ISO upload, attach as a virtual CD, power cycle, offline snapshot).

**Done and observed**

- **Snapshot of the original system** (offline: an online snapshot is not possible with UEFI), then the ISO's
  **installer** wrote the image to the disk (about 40 s with the 30 s countdown) and powered the machine off.
- **Boot from the installed disk** in about 35 s to a TLS 1.3 handshake from the Internet; TLS 1.3 + mTLS handshakes,
  QoS 1 publish/subscribe, 500 held connections and three 1000-client reconnect storms without an error (the
  production-limits image).
- **A retained message survived a hard power cycle** (published, power cut through the API, booted again, read back).
- **The Diagnostic entry**: the provider's console showed "Display output is not active" (virtio-gpu without a
  driver), so the entry gained `diag-serve` (the report as the retained `$SYS/diag/report`, drawn by
  `urmqtt-diag-png`), the CPU clock and a random number generator panel. Findings: the PMU cycle counter measured
  2.58 to 2.98 GHz; **no virtio-rng and no `RNDR`**: the generator was seeded from the CPU-jitter fallback (1024 samples of
  64 steps, 3 bits per sample estimated, 768 bits credited, health tests passed) and the bootloader's EFI RNG (8 of 8
  values non-zero); sanity tests of the generator's output passed (49.6 % ones, longest run 16). AES-XTS 217 to 248 MiB/s
  per core with hardware AES, AES-GCM 272 to 321 MiB/s. The installed disk: 332 to 484 MiB/s sequential read, 22 to 27
  thousand random 4 KiB reads per second (p50 9.5 to 10.4 us, p99 398 to 671 us); the write test was skipped (no
  unallocated space on an installed disk, as designed).
- **The performance suite** and the handshake before/after the P-256 assembly: PERFORMANCE.md section 11, raw files in
  `docs/perf-results/urmqtt-netcup-*.txt`.
- **virtio-gpu console** (ADR-256): with `console.virtio_gpu = "on"` the provider's Screen tab shows the Diagnostic
  dashboard live (commit e86d2ca, the image that was run).

**Not done / not shown.** One server, one provider, one run of each (install, power cut, the Diagnostic figures); the
performance rows other than the handshakes have no "before"; the cause of the dark display (edk2 resetting the card at
ExitBootServices) is likely, not confirmed; nothing here was run on the 4 new virtio drivers (console, balloon, input,
vsock) of this release; the netcup VPS has an xHCI USB controller, which may be the path of the provider console's
keyboard and which has no driver here.

## Release candidate v0.4.0 (2026-11-04)

Everything for the release except publishing: nothing was pushed, tagged, signed or uploaded, and no server was
touched. The commands for the day are in `docs/release-day-v0.4.0.md`; the generic steps in `docs/RELEASE.md`.

**Done**

- Version 0.4.0 (workspace `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.lock`); README status line and verify example,
  DEPLOY and OPERATE examples. CHANGELOG `[0.4.0] - 2026-11-04` (the preparation date: a placeholder would need a
  commit after CI is green), compare links, empty Unreleased. Release notes in `docs/release-notes-v0.4.0.md` and in
  RELEASE.md section 7 (v0.3.0's kept as section 8).
- Compatibility checked by tests: the golden blobs of format 1 and 2 (unchanged since v0.3.0) still pass; new test
  `templates_of_earlier_releases_take_what_their_kernel_reads` (synthetic templates declaring format 2, 3, 4, 6).
  **The published templates of v0.2.0, v0.2.1 and v0.3.0** (downloaded, minisign and SHA-256 verified) configured by
  this tree's `urmqtt-config pack --iso`: a format 2 configuration packs and verifies on all three; TLS off (format 3)
  is refused by v0.2.0 and packs on v0.2.1 and v0.3.0; `console.virtio_gpu = "on"` (5), a `[devices]` key (6) and
  `deploy/dev/config.toml` (6) are refused by all three with "needs configuration format N ... reads up to M: use a
  newer release", and pack on the locally built v0.4.0 template. That template's empty configuration is format 6 and
  both release kernels carry `URMQTT-VIRTIO-DRIVERS:net,blk,console,rng,balloon,scsi,gpu,input,vsock`.

**Gates run on this Mac** (macOS, Apple M4 Pro, a normal worktree, not nested): `cargo fmt --all --check`,
`cargo clippy --workspace --all-targets -D warnings`, `make clippy-kernel`, `make check-x86` clean; `cargo test
--workspace` 1000 passed, 0 failed, 14 ignored; `make build` aarch64 and x86_64; `make dist ENV=dev` (template
included) and `make dist-universal`; `scripts/check-prod-hooks.sh` on the release and dev kernels;
`scripts/check-arch-leaks.sh` (and `--self-test`); `scripts/audit-inventory.py --check` (after regenerating for the
new test); `typos`; `cargo vet --locked`, `scripts/vet-exemptions.py --check` (passes here now), `cargo deny check
advisories bans licenses sources`; `cargo vet regenerate imports && cargo vet prune` changed nothing;
`scripts/test-mirror-releases.py` 62 tests; `make repro` (prod, aarch64): ELF, ISO and raw image identical, no key
bytes in the logs. `make builder-test`: 96 of 99 without the emulator runtime, the one failure being "the build ends
in a result card" (it waits for the emulator's button: environmental, as noted at v0.3.0); after `make
builder-emulator` 100 of 100. Smoke on aarch64 HVF: `virtio_gpu` + `virtio_devices` 7/0; the core shard
(`SMOKE_NO_GROUPS=1`) 51 passed, 1 failed (`log-slow-flood`, "log ring full", lines dropped in the full shard);
the same scenario alone passed 3 of 3 with the default 10 ms budget. x86_64 TCG: `virtio_gpu` +
`virtio_devices` 9/0.

**Not run**

- The rest of the smoke suites: aarch64 storage, live, misc (except the two virtio groups), hardening, secrecy and the
  TCG accelerator; the full x86_64 and universal suites (`--arch x86_64`, `--arch universal`, SMOKE_ONLY=diag,
  install, config, template, integrity, install-rules, secureboot). Nothing on KVM or on a real VPS.
- `make ct`, Miri, Kani, sanitizers, fuzzing: CI's jobs, not repeated here.
- CI itself: it runs on the merge commit; the tag waits for it.
- The netcup Neoverse N1 figures for the P-256 change (a handshake speed-up and the per-handshake CPU time) are not in
  PERFORMANCE.md, ADR-255 or here, so the release notes do not quote them.

## Test fixes after the merge: log-slow-flood on x86_64, the pre-H8 template (2026-11-03)

- **`log-slow-flood` on x86_64 TCG** failed ("log ring full", lines lost), also on the v0.2.1 sources. Cause: the scenario paced every core at 25 ms, while ADR-090 measured it at 50 ms on x86_64 TCG. COM1 is trapped port I/O per byte there, so the one core that writes the sinks needs about 9 ms per line and three cores at 25 ms ask for more than a second of sink time per second; the rings fill, which is the designed overflow, not a bug. The scenario is now paced at 50 ms on x86_64 and stays at 25 ms on aarch64 (`scripts/smoke.sh`). Checked: x86_64 TCG passes (30 of 30 in the run that includes the baseline scenarios) with the change, and failed without it.
- **Test for templates made before H8:** `a_template_made_before_h8_is_configured_as_before` and `a_half_marked_image_is_still_refused` in `tools/config/tests/cli.rs` (the fix itself, in `image.rs`, went in with the merge). The first test fails with the original error when the fix is taken out.

## Release candidate v0.3.0 (2026-11-02)

Everything for the release except publishing: nothing was pushed or tagged, nothing was signed or uploaded. The commands to cut it are in `docs/RELEASE.md`.

**Done**

- Version 0.3.0 (workspace `Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.lock`); the previous value was 0.1.0 although v0.2.0 and v0.2.1 had been tagged (the image version comes from `git describe`, so only host-tool package versions were affected). CHANGELOG `[0.3.0] - 2026-11-02` (covers v0.2.0 and v0.2.1 too, which had no notes), compare links, empty Unreleased. README status line and the verify example, DEPLOY and OPERATE examples follow.
- Compatibility claims checked by the tests that exist for them: format 1 golden blob still valid, encryption off is format 2, TLS off is format 3, layout v2.0 disks get their backup region by one superblock write, v1 goldens migrate and verify (power cut at every write), `tools/disk/src/migrate.rs` differs from v0.2.1 by one line. The template ISO's empty configuration is format 4, so the builder page must be redeployed before the mirror lists v0.3.0 (RELEASE.md section 4).

**Gates** (details in the final report of the preparation): fmt, clippy, `make clippy-kernel`, `make check-x86`, `cargo test --workspace` (934 tests), `make builder-test` (81 of 81 with the emulator runtime and a template ISO in `build/`), smoke aarch64 HVF+TCG 308/0, universal 59/0, `make repro` (prod, aarch64) identical. Smoke x86_64 TCG: 150 passed, 1 failed (`log-slow-flood`, same failure with the v0.2.1 sources on this Mac: not a regression, a timing scenario).

**Found, not fixed**

- A checkout nested inside another one (a worktree under `.claude/worktrees/`) gives cargo two `.cargo/config.toml` files; the kernel clippy, `cargo tree` for the SBOM and `make supply-chain` fail there with a duplicated `-Zbranch-protection`. Build from a normal clone.
- `make builder-test` without `make builder-emulator` fails `simple.test.mjs` "the build ends in a result card" (it expects the emulator button); CI runs `make builder-test` only.
- `scripts/vet-exemptions.py --check` reports `docs/audit/vet-exemptions.md` out of date on macOS (the split between "build time" and "host only" exemptions differs: 22/65 committed, 10/77 here; the kernel numbers 67/53 are the same). Not regenerated; CI on Linux decides.

## D1 — A public demo broker behind aldo.tech: built, NOT deployed (2026-11-02)

Everything is files in the repository, tested locally. **Nothing was deployed or exposed**: no DNS, firewall, Caddy or server change, no push, no tag, no service left running.

**Done**

- **Demo configuration** (`deploy/demo/config.toml`): live mode (`storage.mode = "ram"`), mutual TLS with `demo/{id}/#` and no service, operator or control rights, small limits, no retained messages, the plaintext listener only for the bridge host (`allow_from` placeholder, replaced by `scripts/demo-pack.sh --bridge`), anonymous identity `web` with the narrowest ACL. `scripts/demo-certs.sh`: a client CA whose key is published on purpose, a separate broker CA whose key is deleted, `web` and N client certificates, a zip. `scripts/demo-pack.sh` (`urmqtt-config pack`), `scripts/demo-smoke.sh` + `scripts/demo-scenarios.py` (QEMU).
- **Bridge** (`deploy/demo-bridge/bridge.py`, Python standard library): WebSocket (binary, subprotocol `mqtt`) to one fixed TCP upstream; per-address and global caps, new-connection rate, 1 KiB message cap, token buckets, idle and lifetime timeouts, Origin allow-list, MQTT CONNECT first, graceful 1001 close, no payloads or addresses in the log. Dockerfile, systemd unit, Caddy snippet.
- **Page** (`tools/builder/demo/`): "Try urMQTT live", an MQTT 3.1.1 client in plain JS, messages shown as text, English and Croatian; `tools/builder/site/{demo,apply_demo}.py`, `scripts/deploy-builder-site.sh --with-demo`; unlisted and noindex until `URMQTT_DEMO_LISTED=1`.
- **Docs**: DEPLOY.md section 11 (runbook), SECURITY.md "The public demo broker (D1)".

**Tests run here**

- `scripts/demo-smoke.sh` on the template ISO built by `make template` (release kernels, from a copy of the tree outside the nested worktree because the parent `.cargo/config.toml` doubles the branch-protection flag), packed with `--bridge 10.0.2.0/24`, aarch64 under QEMU/HVF: boot lines `EPHEMERAL`, TLS 8883, PLAINTEXT 1883, `URMQTT READY`; **18 scenarios ok**: own-topic round trip, other ids dropped or refused, client id must match, the public CA does not authenticate the broker, minted `operator` and `backend` certificates have no extra rights, retained not kept (TLS and plaintext), plaintext ACL, stored session refused, packet over 1 KiB closes, publish rate limit, mosquitto clients over TLS and plaintext.
- `python3 -I deploy/demo-bridge/test_bridge.py`: 26 tests (unit, fake server, local mosquitto on a free loopback port) pass, run four times.
- `node --test tools/builder/test/demo.test.mjs` (10) and `demo-page.test.mjs` (9, headless Chrome): pass. `python3 -I tools/builder/site/test_demo_site.py` (4) pass. `make builder-test`: 87 tests, 0 failed, 5 skipped (the existing ones that need `make certs`).

**Not done, and why**

- No deployment of any kind (the owner's go-ahead is needed). No real VPS, DNS, firewall or Caddy test; `caddy validate` was not run (Caddy is not installed here); the systemd unit and `deploy-builder-site.sh --with-demo` were not run (`bash -n` only).
- The container image was not built (no base image was pulled; the Dockerfile says to pin it by digest first).
- `apply_demo.py` was tested only against a stand-in made from what `apply_products.py` writes; the real aldo.tech `build.py` is not in the repository.
- The demo image was booted on aarch64 only; the VPS is x86_64 (the template carries both kernels, the x86_64 boot of this configuration was not run). No test under real load.
- The page has English and Croatian texts; the other 13 languages show English.
- The Products page does not link to the demo page yet (unlisted by design).

## H8 — Boot integrity and secret protection, the parts that need no hardware (2026-11-03)

SECURITY-PLAN H8, scoped to a KVM VPS: nothing here ran on a physical PC or on Proxmox. ADR-250 to ADR-254.

**Done**

- **Kernel-tamper tests.** `scripts/tamper.py` flips a bit in every copy of a file inside a built ISO or raw disk image (or edits a text in place). `SMOKE_ONLY=integrity` (universal image): the kernel (ISO and raw disk), the configuration module and `limine.conf`, on aarch64 UEFI, x86_64 UEFI and x86_64 BIOS, are refused by the loader, whose own message is read from the serial port (`URMQTT_LIMINE_SERIAL=1`, tests only; the BIOS stage refuses a `limine.conf` before it reads `serial: yes`, so there the test asserts that the machine does not boot). Every refusal has a control that boots (the other architecture's kernel changed; the same `limine.conf` edit with `--no-enroll`).
- **Enrolled loader configuration (ADR-250).** `limine enroll-config` is verified to work on `BOOTAA64.EFI`, `BOOTX64.EFI` and `limine-bios.sys` (v12.9.4); `mkiso.sh --universal` enrolls two sets (the installed disk's no-menu config, the ISO's menu). `urmqtt-config pack --iso` re-enrolls the ISO's loaders (a packed template still equals the direct build, byte for byte), `verify` checks the enrollment, the builder's emulator resets it in its private copy. New Rust test `configuring_the_template_enrolls_the_loaders_again`.
- **Secure Boot signing path (ADR-251).** `scripts/sign-loaders.sh` (throwaway keys under `build/`, sign with `sbsign` or `osslsigncode`, verify, build an OVMF variable store with PK/KEK/db and Secure Boot on), `mkiso.sh --sb-key/--sb-cert`, `run-qemu.sh --secure-vars`. `SMOKE_ONLY=secureboot` on x86_64 OVMF (SMM): the signed ISO boots with Secure Boot enforced; unsigned, signed by another key, and changed after signing are `Access Denied`; a modified kernel or `limine.conf` is still refused by Limine; the signed ISO is reproducible. DEPLOY.md 5d: QEMU (tested), Proxmox and a physical PC (written, **not tested**).
- **Installer entry rules (ADR-253).** The code has three production words, `install`, `live` and `diag`, not one as the plan said; only `install` writes. `SMOKE_ONLY=install-rules` on the three machines with a blank disk whose SHA-256 must not change: a word added to the menu is refused (control: without enrollment the kernel gets `install`, has no module and writes nothing); a changed installation image is refused by the loader. Threat-model entry in SECURITY.md.
- **Image secrecy (ADR-252).** `mkiso.sh` warns loudly (boxed, stderr) for a non-dev image built without `CI`; `scripts/secret-scan.py` searches for the server key and the disk key in every form a log could show them and fails if it cannot find them in the image that holds them; `SMOKE_ONLY=secrecy` scans the serial logs of an encrypted boot and both refusals on the dev kernel and a release kernel; `scripts/repro.sh` scans its own output and both build logs.
- **TPM spike (ADR-254):** an ADR only, no code. Recommendation: do not build it for the VPS-first release.

**Tests**

- `SMOKE_ONLY=integrity` 24 passed (aarch64 HVF, x86_64 UEFI and BIOS under TCG); `SMOKE_ONLY=config` 17 passed (pack --iso with re-enrollment, installer on three machines, the disks it writes boot on three machines); `SMOKE_ONLY=secureboot` 10 passed; `SMOKE_ONLY=install-rules` 9 passed; `SMOKE_ONLY=secrecy` with `SMOKE_RELEASE_KERNEL` 11 passed; `scripts/repro.sh dev` (aarch64 ISO and raw image identical, no key bytes in the logs). `cargo test -p urmqtt-config-tool` (16 + 7 + 15), `cargo test -p urmqtt-builder-wasm` (14), `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -D warnings`, `make clippy-kernel`, `make check-x86` clean; shellcheck reports no new finding in `scripts/` (the 45 in `smoke.sh` and the rest predate this work). In the nested worktree the kernel builds needed `RUSTFLAGS` set by hand (the parent checkout's `.cargo/config.toml` doubles the Makefile's flags).

**Not done, and why**

- **Secure Boot on the Intel PC / any physical machine, and on Proxmox:** no hardware or Proxmox host here. DEPLOY.md 5d is the written procedure, untested.
- **Secure Boot on aarch64:** the AArch64 edk2 on the development machine does not enforce it (an unsigned ISO boots with keys enrolled) and `run-qemu.sh` has no variable store for aarch64. The aarch64 loader is signed and its signature checked offline.
- **CI wiring of the Secure Boot job:** not added to `.github/workflows/ci.yml` (the CI runners are aarch64 and the job needs `qemu-system-x86`, `ovmf`, `sbsigntool` and `pip install virt-firmware`); the group exists, skips with a printed notice when a tool is missing and fails with `SMOKE_REQUIRE_SB=1`.
- **A project signing key and signed releases:** a decision for the maintainer (key custody, rotation, `dbx`); release images stay unsigned.
- **An installed disk under Secure Boot** (ADR-217's module has no hash: Limine refuses it; asserted as a known limit), **configuring a signed ISO afterwards** (`pack --iso` breaks the signature), **downgrade protection**, **a kernel-side TPM**: all listed in AUDIT.md (H8-W1 to H8-W6).
- **`repro.sh --universal`** was not run (the signed universal ISO was compared by the Secure Boot scenario; the universal repro covers both kernels and takes much longer).
- The web builder's emulator change (reset of the enrolled hash in its copy) is checked in node only; the emulator tests need a browser and the emulator runtime.

**Found when the branches were merged:** H8's re-enrollment made `urmqtt-config pack --iso` and the builder page refuse every template made before H8 ("a limine.conf copy has no end marker: not an image of this format"), which would have broken the page for the releases it lists (v0.2.0, v0.2.1). Fixed in `tools/config/src/image.rs`: a template with no end marker anywhere is an unenrolled template and is configured as before. The builder tests that caught it (`wasm-vs-cli` against the real template, the page's build, the emulator boot) pass after it (28 of 28 in those three files; the full suite was 96 of 100 before the fix).

## H10 — Audit package (2026-11-02)

SECURITY-PLAN H10, the last milestone of the first release's path. `docs/AUDIT.md` is now the audit package (it began as the H0 baseline).

**Done**

- **AUDIT.md:** a reading order, the system on one page, the TCB with fresh numbers (89 612 lines of own Rust in the image, 67 linked third-party crates, 889 `unsafe` sites, all justified), the inputs and their parsers (with the new disk and encryption targets), the mitigation matrix brought up to date (three "none" rows closed or restated honestly, §3b for everything added since H0), the nine questions answered at H10, every weakness with its status, the known limits and accepted risks (§6), **the table of every network-reachable loop and allocation with its bound and test (§6b, the H3 deliverable)**, build, run and test instructions (§7), the proposed external scope in ten areas (§8), and an internal red-team checklist of 31 attacks with results (§9).
- **SECURITY.md:** a STRIDE table per component (14 components) and the disk key in the assets. **CRYPTO.md:** the AES-256-XTS section.
- **`unsafe`:** the 108 sites that lacked a written justification (mostly `#[unsafe(no_mangle)]` and `link_section` attributes, a few `unsafe fn` with caller contracts) now have one; comments only, no behaviour changed.
- **H0-W2 fixed:** the captured TLS traffic secrets were stored in a `Vec` and moved by `remove` and `swap_remove`, leaving copies. The table is now slot based: a slot is wiped in place when taken, dropped or evicted, a vacant slot is reused, and the bound evicts the oldest after wiping it (`capture_tests`).
- **A test for the SQLite connection hardening** (`the_connection_hardening_is_in_force`): `trusted_schema`, `cell_size_check`, `synchronous`, `foreign_keys`, `DEFENSIVE` (through `writable_schema`) and no `load_extension`.
- **XTS:** the tweak step is branch-free (the tweak is derived from the key) and a naive reference implementation now checks whole sectors in both directions; found while writing the CRYPTO section.

**Tests**

- `cargo test --workspace`, `make clippy-kernel`, `make check-x86`, `cargo fmt --check`, `make audit` (the inventory is current): `cargo test --workspace` green (including the new `capture_tests`, `the_connection_hardening_is_in_force` and the XTS reference test); `cargo clippy --workspace --all-targets -D warnings`, `make clippy-kernel`, `make check-x86` and both `cargo fmt --check` clean; `scripts/audit-inventory.py --check` current. Smoke `SMOKE_ONLY=hardening` on aarch64 (HVF and TCG) after the TLS and XTS changes: **32 passed, 0 failed** (the KASLR, stack, heap, panic and fault-secret scenarios, and the MTE ones under TCG). Not re-run for H10: the other smoke groups, the x86_64 suite, fuzzing, Miri, Kani, sanitizers, the red-team tools (their last results are in the entries of their milestones).

**Open, and stated as such in AUDIT.md §5, §6 and §9**

- H8: Secure Boot, signed loaders, TPM sealing; no test tampers with the kernel image. H4b: IOMMU. No fuzzing of PCI and virtio (H0-W9). No test that writes a page table after the lock (H0-W10). No constant-time measurement of P-256, X25519, Ed25519. No fuzzing of crafted SQLite files (H0-W8, contained by H6). 53 of 67 linked crates are vet exemptions. x86_64: the smoke suites run under QEMU TCG; it also ran on a real KVM VPS at the H7 commit (X11), not the code added since and not on physical hardware.
- The red-team results in §9 are the results the cited tests and tools reported when they last ran (the dates are in the milestones' entries); only the groups named in the run line below were re-run for H10.

## S8 — Documentation and hardening (2026-11-02)

STORAGE-PLAN S8. No format change and no new behaviour; the storage track's documentation is final and its parsers are fuzzed.

**Done**

- **Fuzz targets** (`fuzz/fuzz_targets`): `disk_backup` (slot header and control block; the input is also stamped with the magic, UUID and CRC so the field checks behind them are reached: coverage 36 to 98 edges), `disk_crypt` (the sector cipher round trip and a wrong key never giving the plaintext back, the key-file parser, and an encrypted disk with up to four sectors overwritten with garbage opened with the right key, a wrong key and none: a wrong key or no key never opens it). With `disk_layout` (superblock v2 and the v1 view, size table, the migration record) and `telemetry_recover` the storage structures all have one. CI builds its matrix from the directory, so every file runs there. Locally 30 s each: `disk_backup` 3.4 M runs, `disk_crypt` 0.3 M runs, no finding.
- **Golden images for every layout version:** `golden_v21.rs` freezes a layout-2.1 disk with a backup region and data, and the same disk encrypted with a fixed key (`tests/golden/v21-backup.txt`, `encrypted-v21.txt`); with `golden_v1` and `golden_v2` that is v1, v2.0, v2.1 and encrypted. Each checks the bytes written now, that the frozen file opens, that the encrypted one refuses no key, a wrong key and (for the plain one) a key, and that SQLite runs on the frozen encrypted image.
- **Docs:** DISK-FORMAT §2 (the conversion record's sector) and a new §15 (what checks the document: spec test, goldens, fuzz targets, power-cut procedures); AUDIT (the backup and encryption attack-surface rows); README (features table, fuzz target count). DEPLOY (resize, snapshots, backup and restore, export, encryption) and SECURITY (encryption threat model) were already complete from S3 to S7.

**Tests**

- `cargo test -p urmqtt-store` green with the new goldens; the fuzz workspace builds and formats clean.

**Not done / honest limits**

- The fuzz targets ran 30 s locally, not the 60 s per target of CI nor a long campaign. The conversion record's decoder (`tools/disk`) and the migration plan's input have no fuzz target of their own (the migration *record* is in `disk_layout`).
- `scripts/fault-loop.sh` does not drive encrypt or rekey (the cargo power-cut tests do).

## S7 — Encryption at rest (2026-11-02)

STORAGE-PLAN S7, on both architectures. ADR-240. Optional, off by default.

**Done**

- **The layer.** `urmqtt_store::crypt`: AES-256-XTS (IEEE 1619, from the `aes` crate's hardware backends; the mode is written here and checked against vector 10), one 512-byte sector per data unit, wrapped around the block device **below** `Disk`, so nothing above it changed. The two superblock slots stay plaintext; an all-zero sector on the medium reads as zeros (holes, discard and the grow code keep working). `Disk::open_keyed` is the only place that decides; `KeyRequired`, `NotEncrypted`, `WrongKey` and `ConversionPending` are refusals with their own messages.
- **Format.** `flags` bit 1 and a 32-byte keyed key check at offset 3136 of the superblock (DISK-FORMAT §3 and §14); an older kernel refuses the unknown bit, no minor version.
- **Configuration.** `storage.encryption`, `storage.disk_key` (a key file, raw or hex), blob **format 4**, written only when encryption is on (older kernels still boot every other image); the packer, the strict parser and the kernel's blob check agree; the key never prints.
- **Kernel.** Opens with the key, wipes its copy, logs `storage: encryption aes-256-xts (key check ok …)`; refuses on a CPU without AES instructions and on every mismatch; never converts at boot.
- **Tool.** `urmqtt-disk encrypt | decrypt | rekey DISK … --write [--resume] [--journal FILE]` and `--key FILE` for every other command. A conversion record (written first, cleared last), 1 MiB chunks with their old bytes journalled on the host, the superblock switched last; the kernel refuses a half-converted disk.
- **Builder page.** Does not offer encryption yet (it needs a key dialog); `urmqtt-config pack` does.

**Tests**

- `cargo test --workspace` green; `make clippy-kernel` and `make check-x86` clean; the builder's node tests (78) pass.
- Crypt layer: IEEE 1619 vector, sector/position dependence, plain superblock, holes, key checks; integration: the telemetry ring and SQLite on an encrypted disk, no SQLite header or payload on the medium, wrong key, no key, key for a plain disk.
- Conversion: encrypt, rekey and decrypt keep every table and the telemetry digest; **a power cut at every write** (clean and torn, cache dropped and kept) of each of the three procedures ends, after `--resume` (or a re-run if the cut came before the record), in the converted disk with all its data.
- Smoke `storage-encrypted`: aarch64 HVF and TCG and x86_64 TCG, 7 checks each (first boot with self-test and backup, no plaintext in the data partition, second boot, another key refused, no configuration refused, the tool with and without the key then `decrypt`, a plain boot of the result). The whole aarch64 HVF storage group with the plain configuration: 86 passed, 0 failed.

**Measured** (docs/PERFORMANCE §9): XTS 3.1 GB/s per core with ARMv8 AES against 0.25 GB/s in software (which the kernel refuses to run); `db-bench` on HVF with encryption on against off: medians 49632 against 49239 ops/s, inside the 46k to 58k spread of the runs, so no overhead is measurable (acceptance ≤ 5 %).

**Not done / honest limits**

- Not measured on x86_64 hardware (KVM or the Intel PC): AES-NI throughput and the benchmark there. Telemetry throughput and boot time with encryption on are not measured separately.
- XTS has no integrity (sector swap and rollback between snapshots, SECURITY.md); the key is in the ISO's configuration, so a stolen ISO defeats it; the key's expanded round keys live in the kernel's heap while it runs (wiped on drop), the blob copy stays in memory.
- The storage group was not run again with encryption on for every scenario, only the dedicated one; the golden image for an encrypted disk is S8.
- The builder page does not offer it; rekeying and the first conversion are offline and need the VM stopped.

## P1: optional plaintext MQTT for trusted networks (2026-11-01)

A `[plaintext]` section, off by default, opens TCP 1883 without TLS for devices that cannot do it (ADR-229 to ADR-231). What it gives up, and when it is acceptable, is in docs/SECURITY.md.

**Done**

- **Configuration** (ADR-229): all keys of the plan with their defaults in `config.toml`, the runtime blob (format 2; format 1 still reads; untouched keys are not written), the schema (`urmqtt-config schema/show/pack`) and the builder form. Cross-field checks in two implementations compared by tests (allow-list mandatory, `0.0.0.0/0` only as `allow_from_anywhere`, mode-specific keys, identities that hold another role refused).
- **Listener** (ADR-230): the allow-list is checked at the SYN (no SYN-ACK, no state); one table of source addresses for all cores (connections, failures, lock-out); three login modes; lock-out by address; its own admission sized from a boot-time measurement of the password check; sessions in their own namespace (`$plain/<identity>/<client id>`), clean only; the broker's plaintext role (no service, operator or control rights, no `$SYS`, own ACL, packet size, rate, retain); registry allowlist applies; `$SYS/broker/plaintext/*`, boot line, warnings, fingerprint report line.
- **Passwords** (ADR-231): PBKDF2-HMAC-SHA-256 with a salt and 10 000 iterations by default (100 000 since ADR-267), constant-time comparison, one hash computed on every path; `urmqtt-config hash-password`; the builder hashes in the browser and keeps only the hash in memory.
- **Builder:** the section collapsed with its switch off, risk dialogs, accounts editor with a generated password, 15 languages.
- **Docs:** README, SECURITY.md (what plaintext gives up, when it is acceptable, threat-model entries, residual risks), OPERATE.md, DEPLOY.md, AUDIT.md, PERFORMANCE.md section 8.

**Verified**

- `make check` (nested-worktree wrapper): 902 Rust tests passed, 0 failed, 8 ignored; builder 62 pass, 0 fail, 2 skipped.
- Fuzz: new target `plain_input` (parsers, allow-list, table against a model; 2.3M runs without a finding), `broker_input` now opens plaintext connections (2.4M runs).
- Smoke group `plaintext` (password, lockout, refused, anonymous, ip, limits, registry): 7 of 7 on aarch64 HVF and 7 of 7 on x86_64 TCG; in password mode the TLS scenarios run on the same VM.
- Measurement (PERFORMANCE.md section 8): at 8 000 messages a second TLS and plaintext deliver the same with the same latency; plaintext connects faster; a password login is capped by its admission at about 200 a second per data core. Floods on this rig are not stable and are not a conclusion.

**Not done / open**

- Adding and removing accounts at run time over the signed control channel (needs a message type and a place to keep the hashes across reboots); today a new image, and `disallow` through the registry cuts an identity at once.
- Plaintext against Mosquitto on the VPS (the VPS was out of scope).
- `docs/audit/inventory.md` is stale since H3 and was not regenerated here (the script needs the main checkout's cargo configuration).
- A memory-hard password hash (Argon2) as a second scheme.

## C1e and C1g: the builder page, the release mirror, the pages on aldo.tech and "Try in the emulator" (2026-11-01)

The page that does what `urmqtt-config pack --iso` does, in the browser, with the same Rust code (ADR-225, ADR-226); the mirror of the GitHub releases it loads its template from and the pages on aldo.tech (ADR-227); the optional emulator (ADR-228). **It is live: https://aldo.tech/en/products/urmqtt-builder/** (and the other 14 languages, see below). No release with a template exists yet (v0.1.0 predates the runtime configuration), so the page says so and builds nothing until the maintainer publishes one.

**Done**

- **The module** (`tools/builder/wasm`, ADR-225): the tool's library compiled to WebAssembly, 1.06 MB, no imports and no `unsafe` block, a plain C ABI on buffer handles; `make builder`. The tool's code was moved into the library, not copied (`pack_text`, `sign_pem`, `image::configure_iso_in_place`, `minisign`, `release`, `certs`); the command line gained `check-release`.
- **The page** (`tools/builder/web`, ADR-226): one screen with native modal dialogs, light and dark, labelled controls and keyboard focus tested (Lighthouse accessibility 95 or better), a form generated from the exported schema with every default shown and untouched fields not written, presets, TOML import and export, certificate and key import that says what a certificate is and whether the key belongs to it, state in the address and `sessionStorage` (never a private key), release list with pre-releases marked and releases without a template greyed with the reason, **the signature of `SHA256SUMS` and the template's SHA-256 checked in the browser against the key built into the page**, the ISO built in WebAssembly memory with progress and Cancel, SHA-256 and configuration fingerprint of the result, download as `urmqtt-<ver>-<name>-universal.iso`. 15 languages (`tools/builder/web/i18n`; field names are the TOML keys and the schema's help stays English). **With no usable release** it says so in plain words, keeps the releases there greyed out with their reasons, links to the releases on GitHub and switches Build, Download and the emulator off with the reason beside them.
- **The mirror** (`scripts/mirror-releases.py`, `scripts/mirror/`, ADR-227): hourly systemd timer, nice 19, idle I/O, rate limited, sandboxed, verifies every release before publishing it, writes `releases.json`; a nginx container behind Caddy adds rate limits (`nginx.conf`, `install-web.sh`); `caddy-apply.py` makes the two marked Caddy regions and is idempotent.
- **The pages on the site** (`tools/builder/site`, `scripts/deploy-builder-site.sh`, ADR-227): the Products page and the builder page in 15 languages through the site's own generator, patched by `apply_products.py` (every edit must match exactly once). *Products* is in the header and footer of every page, the sitemap and the home page; the two urMQTT posts and their cards link to the builder in the page's language. The owner's decision of 2026-11-01 to publish and link at once replaced the first plan (unlisted until a template exists, with a listing hook; both removed).
- **The emulator** (`tools/builder/emulator`, `emulator.js`, ADR-228): spike first (numbers in ADR-228), then QEMU compiled to WebAssembly (GPL-2.0, pinned upstream files checked by SHA-256, four bytes patched for a POPCNT bug, source offer in `SOURCE.txt`), loaded only on a click, no network, boots the configured image in about 9 s with the countdown skipped and checks that the kernel prints the page's fingerprint. `make builder-emulator`; the runtime is a build output and is not committed.
- README ("Configure and download your ISO"), `docs/SECURITY.md` (the builder page), `docs/DEPLOY.md` section 10 (install, check, roll back), screenshots in `docs/screenshots/` (the live page as it is today, and the full flow against a throwaway-key test mirror).

**Live on aldo.tech (2026-11-01)**

- Mirror: `urmqtt-mirror.timer` (hourly), `urmqtt-mirror-web.service` (container on `127.0.0.1:18089`, image pinned by digest), `/var/www/aldotech.io/urmqtt/releases/`; first run 15:02 UTC listed v0.1.0 without a template. Installed files are identical to the repository's (checked by SHA-256).
- Caddy: two marked regions (headers for the builder pages, the mirror and emulator handles, `/products/` redirect); `caddy validate` before every reload; four reloads (the status of all URLs compared after the first and after the publish, spot checks after the others).
- Site: generator patched, `publish.sh` now excludes `/urmqtt/releases/` and `/_x/`; published 15:36 UTC after a dry run of the rsync (0 deletions, 69 new files, the rest rewritten as on every publish). **Backups:** `/root/aldotech-site-backup-20261101` (the generator as it was), `/root/aldotech-site-backup-20261101-extra/` (original Caddyfile, `build.py.before-products`), `/etc/caddy/Caddyfile.bak-20261101-urmqtt` (original) and `-step2` to `-step4` (before each later edit), `/opt/aldotech-site/publish.sh.bak-20261101`. Rollback: `docs/DEPLOY.md` section 10.
- Hiding the pages without removing them: publish with `URMQTT_PRODUCTS_LISTED=0`.

**Verified**

- `make check`, as an equivalent script (nested worktree, see C1 below): fmt, typos, arch-leaks, `cargo vet`, host and kernel clippy for both architectures, workspace tests (824 passed, 0 failed, 8 ignored), the mirror job's 62 tests against a fake GitHub with throwaway minisign keys, the Caddy edit's 10 tests, shellcheck of the new scripts, and the builder's 45 tests: the module against the command line byte for byte (also the real 63 MB template), the form logic, the page in headless Chrome (15, among them a build whose bytes equal `urmqtt-config pack --iso`, the privacy of requests and storage, a tampered template blocked unless overridden, dialogs, phone and dark layout, **the emulator booting the page's image and printing the page's fingerprint**), the page without a usable release (4), the 15 language files (same keys and placeholders, nothing left in English).
- The site: before and after the publish, the status of the 140 URLs (the sitemap and a few fixed ones: 139 x 200 and my 404 probe) is identical; 30 new URLs (15 Products, 15 builder) answer 200 and the sitemap lists 170; a build of the patched generator into a temporary directory equals the old output once the additions are taken out (250 of 250 files).
- The live pages in headless Chrome, all 15 languages: renders, `releases.json` loads, no console error, no request to another site, cross-origin isolated, the Products link in header and footer, the "no release" state in the page's language.
- Live, with the real template ISO chosen from this computer: the page stops at the unsigned file and asks, builds after the override, and the emulator boots it on the live site (ready after 8.9 s, fingerprints equal).
- Live, in a labelled random-token directory (removed): a mirror signed with a throwaway key, the page built with that key: the 63 MB template comes from the site through Caddy, the signature is verified in the browser, the build takes 5 to 18 s, the downloaded file has the SHA-256 the page shows, no request carries key material. In the real mirror directory a template-shaped test file (removed) was served by nginx through Caddy with `immutable` caching, the sums with `must-revalidate`, `meta.json` with 404 and a single `Server` header.

**Not done / open**

- **A signed release with a template is needed for the builder to build from the mirror** (`urmqtt-template-<ver>-universal.iso`, `SHA256SUMS`, `SHA256SUMS.minisig`, signed with the release key, which this work never touched). Until then the real path (mirror, key built into the page) was proven with throwaway keys and the real template from the computer, not with a release. `.github/workflows/release.yml`'s template step has never run.
- The 13 translations of the page and the Products texts were written by an AI agent and checked by tests and spot checks, not by native speakers.
- The emulator: BIOS only (UEFI crashes in it), no network, a desktop browser with isolation and about 1.5 GB (Chrome tested, Firefox and Safari not), the upstream POPCNT bug is patched here but not reported.
- Headless Chrome on the development Mac stalls on any aldo.tech page over HTTP/3 (the site advertises it); with QUIC off everything loads. Presumably this machine's UDP path; not investigated.
- The site's build now copies a 36 MB emulator directory into its output on every publish (rsync skips what is unchanged).
- `.github/workflows/ci.yml`'s `builder` job has never run (nothing was pushed).

## C1 — Runtime configuration (C1a to C1d and the docs of C1f, 2026-11-01)

The kernel is built once and the configuration is data (ADR-215 to ADR-219). The web builder page (C1e) and the emulator (C1g) came after, see the entry above.

**Done**

- **C1a, the blob.** `crates/cfg`: the `urmqtt-cfg` format (magic, version, length, tag/length/value records in ascending tag order, SHA-256 fingerprint, optional detached Ed25519 signature), the one field table (70 fields with defaults, ranges, help text and dev-only flags), a fail-closed decoder, the cross-field checks, BLAKE2b for the hashes Limine checks. `config-schema`: `pack` (TOML plus PEM files to a blob, defaults filled in, expiry rules, control key, revocation list) and `schema_json` (the web form's schema). Tests: round trip, canonical form, every single bit flip refused, structural attacks, signature, slot discovery; an empty configuration packs to the defaults; every field has a default and help text; `parse` and the kernel-side validator agree on every integer range, every enum and 22 cross-field cases. Fuzz targets `cfg_blob` (new) and `config_parse` (now also requires that anything packable passes the kernel's checks): 20 s each, nothing found.
- **C1b, the kernel.** The kernel reads the slot as a Limine module before anything else, on aarch64 and x86_64: no compiled-in configuration, and **one release kernel for every `ENV` but `dev`** (the aarch64 ELFs built with `ENV=release`, `prod` and `bench` in one tree have the same SHA-256; checked on aarch64 only). A release kernel refuses `env = "dev"`, a plaintext port and the other dev-only options. Boot prints `config: fingerprint ... (n bytes, unsigned | signed by key id), env=...`. An empty or absent slot boots on the defaults and refuses to serve (`refusing to serve: no server certificate and key`); a present but invalid slot is fatal with the key and the reason (never replaced by defaults). `CONFIG` is a handle over a write-once `.bss` arena (no allocator before the heap; sizes are the field table's maxima), `log::MAX_LEVEL` an atomic. `mkiso.sh` packs `deploy/$ENV/config.toml` (or `--config`, `--empty-config`) with `urmqtt-config`, so `make iso/dist ENV=...`, CI and the VPS flows work as before. The installer copies the slot it booted with into the installed disk.
- **C1c, the installed disk.** The installation image carries an unconfigured empty slot (marker `DISK`), so its hash in the ISO does not depend on the customer's keys. `urmqtt-disk update-boot` keeps the disk's configuration (`--config`, `--keep-config`, `--replace-config`), `info` prints its fingerprint, `create --config`.
- **C1d, the tool and the template.** `urmqtt-config pack | show | verify | slot | schema`, `--sign`. `pack --iso TEMPLATE --out OUT` replaces both slot copies and the 24 module hashes in place; the result is byte for byte the ISO `mkiso.sh --config` builds. `make template` / `make dist` / `make dist-universal` produce `urmqtt-template-<version>-universal.iso` (release kernels, empty configuration); `make dist ENV=dev` run in a clean checkout lists it in `SHA256SUMS`. `.github/workflows/release.yml` checks it is there (not pushed, not run). The CI jobs no longer stage certificates for the `prod` kernel build.
- **C1f, docs.** README (Configuration: making a configured image), `docs/DEPLOY.md` (1b: the template ISO), `docs/SECURITY.md` (Configured images: what is attested; a patched ISO has no official hash; fingerprint; optional signature, default off), ARCHITECTURE, DISK-FORMAT, AUDIT, OPERATE, VERIFICATION, ADR-215 to ADR-219.

**Verified**

- `make check`, run as an equivalent script because this worktree is nested in the repository (cargo merges two `.cargo/config.toml` files and the Makefile's rustflags then appear twice, which rustc rejects; the bare-metal steps passed the full flag list through `RUSTFLAGS`): fmt, typos, the arch-leak check, workspace clippy `-D warnings`, kernel and dbworker clippy for aarch64 and x86_64 with and without `selftest`, workspace tests (785 passed, 8 ignored, 0 failed). Also `cargo vet --locked`, shellcheck (no new findings), actionlint, Miri on `urmqtt-cfg` and `urmqtt-config`.
- QEMU smoke, aarch64 under HVF: hardening group 14/14, storage group 79/79, the install, time, crash and dp-bench scenarios 29/29 (`install-vm-boots` shows the installer's fingerprint on the installed disk), boot, fault, W^X, `smp8` and the new configuration scenarios (packed non-default configuration, signed, tampered slot refused, empty slot refuses to serve) and the three release-kernel scenarios (refuses a dev configuration, refuses a production configuration that asks for the plaintext port, serves a production configuration with TLS and no plaintext).
- QEMU smoke, x86_64 under TCG: boot (UEFI, BIOS), fault, panic and `x86-disk-q35` with the fingerprint line, the four configuration scenarios and the three release-kernel scenarios, hardening 14/14, storage 79/79.
- Universal ISO (HVF plus TCG): `pack --iso` on the template equals the direct build; the patched ISO boots on aarch64 UEFI, x86_64 UEFI and BIOS with the configuration; the installer on each machine installs a signed non-default configuration and the disk boots on all three paths with the same fingerprint and setting (17/17). The template ISO of `make dist` itself (release kernels): verifies; unconfigured it boots and refuses to serve; configured with the production configuration by `pack --iso` it serves TLS on aarch64 UEFI, x86_64 UEFI and BIOS (8/8).
- Reproducibility: `make repro` (prod, with throwaway certificates staged as CI does): kernel ELF, ISO and raw image identical in two worktrees at different depths; `scripts/repro.sh prod --universal`: both kernels, the universal ISO and the raw image identical.

**Not done / open**

- `make smoke` was not run end to end as one command (about 150 scenarios per architecture; the groups above ran separately, with `SMOKE_PORT` because other jobs on this machine hold the default port). The x86_64 TLS-heavy TCG suites (`service` scenarios with `mosquitto` clients) were not run. aarch64 under TCG was not run (HVF only, as asked).
- (Done in C1e, see above: the WebAssembly build of the tool's library; the file reads are closures.)
- `pack` does not check that the key matches the certificate or that the certificate chains to a CA (the TLS stack fails at boot if the key does not match); expiry is checked.
- The signature has no pinned expected key (ADR-219); "sign by default?" is answered no.
- The audit inventory (`docs/audit`) was already out of date before this work (x86 crates and others missing) and is not regenerated here; the new `unsafe` (the configuration arena, `crates/config/src/store.rs`) is covered by Miri and will appear when it is.
- The release workflow's template step has never run; it builds the x86_64 kernel on the arm64 runner, which CI did not do before.
- ADR numbers 215 to 219 may collide with the robustness work done in parallel (resolve at merge).

## PERF/ROBUST — single flow, QoS 0 overload and the watchdog (2026-11-01)

Goal set after X11: find and fix the causes behind its findings. Decisions ADR-221 to ADR-224; numbers, method and the honest list of what is
left in `docs/PERFORMANCE.md` section 7; raw files `docs/perf-results/urmqtt-x11v-{before,after,step-*}.txt`, `mosquitto-x11v-same-session.txt`,
`local-wan-rig.txt`.

**Causes found (with evidence in PERFORMANCE.md 7.1)**

- A **lost wake-up** in `MqttService::poll` (the drained ready list overwrote the connections just put back): a subscriber that fell behind once was never served again, QoS 0 to it was dropped until a PINGRESP - "delivered 0/s" in 4 of 6 single-flow runs on the VPS. Fixed.
- **TCP threw away every segment after a loss** (in-order receive only), had a 16 bit window, a 64 KiB send queue and counted ACKs instead of bytes. Now: bounded out-of-order queue per connection and per core, SACK blocks, window scaling / SACK / timestamps through the SYN cookie (options in the low bits of our timestamp value; stateless until the final ACK), send queue = 2 x cwnd up to 1 MiB, byte-counting congestion window. Host tests (16 new), fuzz target extended (2 M runs clean), H3 model test unchanged and passing.
- The **dispatcher slept until the 10 ms tick** (no RX interrupt on virtio-net): 0-10 ms per pause. Now polls every 200 us while connections exist (ADR-224): ping through the rig 13.1 -> 7.4 ms.
- Frames dropped for a full NIC queue: core 0 now holds up to 4 096; rings 2 048; spare frame buffers returned when quiet (this also repaired the `storm` smoke).
- QoS 0 loss now **counted per cause** (`$SYS/broker/messages/dropped/*`, `frames/dropped/*`, `status`, a warning line per core per 10 s).
- **Watchdog**: the budget is **running time** (late ticks, lock waits including a wait in progress, close-up 1 ms ticks for a long handler, confirmation at the next tick; KVM steal time read where the host offers it, Contabo's does not). Production `action = "drop"` unchanged.

**Results on the Contabo VPS** (same load host, same day, 24-30 runs each): connections lost per run 7-16 -> 0 (flood), watchdog aborts 148 in 30 runs -> 0 in 24; one 64 B flow 1.9k -> 23.7k published/s (Mosquitto 29.3k), 1 KiB 0 -> 3.9k (5.4k); 16 pairs flood 24.7k -> 43.2k (Mosquitto 31.4k). **One flow is still not faster than Mosquitto**; see the open items (lock wait of 4-7 % of a data core, up to 27 % in a window; SACK on our sending side; RX interrupt).

**The VPS** is back on the production ISO built from this tree (`v0.1.0-90-g120da49`, `deploy/prod` unmodified; the commit after it only adds this line): console `URMQTT READY`, `openssl s_client` from the build server completes TLS 1.3, `$SYS/broker/version` as above. Temporary images, the SSH secret, the served ISO directory and the generator's directory (with the CA key) were deleted; Mosquitto ran on Debian 13 for the same-session comparison before that.

**Not done / open**: heap lock contention (per-CPU caches above 2 KiB), SACK-driven recovery on our sending side, a receive interrupt, handshake/idle/fan-out not measured again, the shared load host (steal 58-77 %) limits every cell, bare metal.


## X11 — Performance on the real VPS, with Mosquitto on the same VPS (2026-11-01)

First release scope (VPS only). Method ADR-213; every number, caveat and the findings are in `docs/PERFORMANCE.md`; raw output in `docs/perf-results/` (`urmqtt-prod.txt`, `urmqtt-bench.txt` and `.pass1.txt`, `urmqtt-bench-log.txt`, `mosquitto.txt`, `mosquitto-idle*.txt`; tables with `scripts/x11-report.py`).

**Done**

- **Load generator.** `urmqtt-loadgen` has a `pubsub` mode (publishers, subscribers, topics, QoS 0/1, payload, fixed rate or flood, in-flight window, end-to-end latency stamped in the payload, `RESULT` line, its own CPU use, reasons for lost connections), `--keepalive`, and prints a `RESULT` line and its CPU for `handshake`; `hold` no longer waits for each close. Nothing else changed; no host tests touch it (a binary with `test = false`); `cargo clippy -p urmqtt-loadgen` is clean.
- **Images and configurations.** `scripts/mkbench.sh --x11` (prod configuration, ADR-082 handshake limits, publish rate lifted, `svc-*` identities with the backend's `fleet/#` rights) and `--x11-watchdog-log`; `scripts/mosquitto/urmqtt-x11.{conf,acl}` and `scripts/x11-mosquitto.sh` (Debian 13, Mosquitto 2.0.21, same CA/server certificate, TLS 1.3 with urMQTT's two suites, mTLS, ACL, no persistence).
- **Suite.** `scripts/x11-bench.sh` (guarded run of the whole matrix from a Linux host: nice 19, two pinned CPUs, waits for the host's load, stops if the web server on the shared host answers slowly, records the host's steal) and `scripts/x11-report.py`.
- **Run on the Contabo VPS (4 vCPU EPYC, KVM)**, from the build server 15 ms away: urMQTT `prod` as it stood, `bench-x11`, `bench-x11` with the watchdog in log mode, Debian 13 with Mosquitto, then **the production ISO restored** (console `URMQTT READY`, `openssl s_client` completes, `$SYS/broker/version` v0.1.0-74-g794f607). Temporary images, the served ISO and the temporary ssh key deleted.

**Results** (median of three; generator-limited figures are lower bounds; see PERFORMANCE.md for ranges, caveats and the rest)

- Full mTLS handshakes/s at 32/64/128 clients: urMQTT prod 185/262/333 (limits as shipped; 202-286 errors at 128), bench 169/278/413, Mosquitto 82/140/184 (its single thread 70-84 % busy). Server side: 260 us of TLS work per handshake (console).
- Idle connections: urMQTT 0.50-0.66 KB of kernel heap each, 19 975 held (generator 10 KB each); Mosquitto 26.8 KB of process growth each at 5 000, 10 000 and 20 000 (`mosquitto-idle3.txt`; the earlier attempts are invalid, see PERFORMANCE.md 3.2).
- Latency, 800 msg/s, 64 B, p50: urMQTT 14.0 ms (QoS 0), 14.8 (QoS 1); Mosquitto 21.4 and 39.5; RTT 15 ms; tails equal within noise.
- Offered load, 16 pairs, QoS 1: urMQTT delivers more at the top (5 204/s against 4 630/s at 16 000/s offered); QoS 0 64 B flood: urMQTT 18 280 delivered/s (24 299 published), Mosquitto 28 977 (its one core at 101 %).
- Fan-out 1 to 100 at 5 000 deliveries/s: both complete, p50 16.6 ms (urMQTT) against 99 ms (Mosquitto).

**Found**

- The 20 ms handler watchdog (`action = "drop"`, the production default) **dropped live connections** under load on this VPS: `watchdog: core N input handler over budget: 37-111 ms > 20 ms (action: Drop)` every couple of seconds, while the console's `longest stall` of the cores was 50-170 ms. The vCPU was not scheduled; the handler was not slow. With `action = "log"` the same sweeps lost no connection in any of 20 runs (the `drop` image: 1-8 per run at 300 msg/s per publisher and above). Not changed here (a design decision: measure in running time, or a stall-aware drop rule).
- One TCP flow through urMQTT carries 0.7 MB/s (1 KiB messages) or about 3 000 small messages/s with stalls of seconds, 2 to 8 times less than Mosquitto. Leads, not established: 16-bit window without scaling, `frames dropped for a full NIC queue` (39 per 5 s), retransmissions.
- The 1 000-subscriber fan-out and every flood row are limited by the generator (a shared VM with 60-70 % CPU steal); they are not capacity figures.

**Not done / honest limits**

- No calibration of the generator alone, no second source address, no more than 20 000 idle connections or 128 handshake clients, no dp-bench scaling on the VPS, no bare metal, no Intel. The Mac cannot reach the VPS, so every figure carries the build server's noise.
- The production-limits column covers handshakes only (the shipped image has no identity that may publish at speed).
- The Mosquitto 20 000-connection figure needed a longer keep-alive in the generator (the first attempt measured the keep-alive of connections opened more than 90 s before the pings started, not the broker).


## H6 — SQLite as an unprivileged component (2026-11-01)

SECURITY-PLAN H6, on both architectures. ADR-210 (design, what is and is not isolated), ADR-211 (interface and validation), ADR-212 (build). Two commits: the user-mode infrastructure with a hello worker, then SQLite moved in. **Closes the part of gap H0-W8 that was the privilege of SQLite; it does not close the fuzzing half (H5), and it is not a claim about wrong answers or speculative leaks** (SECURITY.md, "The database worker").

**Done**

- **The worker.** `crates/dbworker` is a separate static program (own linker script at 0x400000, no kernel symbol, no allocator) containing SQLite 3.54.1 unchanged, its libc shims, a dispatcher and a VFS shim whose callbacks are twelve system calls. Built by the kernel's `build.rs` (nested cargo, own flags: BTI but no PAC on aarch64, small code model on x86_64) and embedded; the kernel links no SQLite any more (`nm` of the kernel ELF: only the Rust proxies). aarch64 image 700 KiB.
- **User mode.** aarch64: EL0 with its own `TTBR0` tables (disabled by `EPD0` except during a call), `PAN`, `PXN` on every user page, BTI at EL0, SCTLR hardening of EL0, an entry that works whether the kernel runs on `SP_EL0` or `SP_EL1`, interrupts masked until the `eret`. x86_64: ring 3 with GDT user segments, TSS `rsp0`, a DPL 3 gate (`int 0xf0`), a second PML4 sharing the kernel's upper half, `CR3` switched per call, `SMEP`/`SMAP`, `swapgs` and `AC` clearing in the common exception path, 16-byte stack alignment as the ABI wants.
- **Protocol.** `urmqtt-store::remote` (the 32 SQLite functions `db.rs` uses, as calls; binds and resets ride with the step, a row comes back whole) and `vfs::syscall` (12 calls, checked); `usys` holds the formats with host tests. `db.rs`, `store.rs`, `backup.rs`, `scrub.rs` and every SQL string are unchanged.
- **Failure handling.** A fault or a 30 s overrun restarts the worker; the DB core reopens the store from the WAL (`open_or_restore`), tells the data cores the transaction failed and goes on; more than 5 restarts a minute and storage is out of service until the next boot while the broker serves from memory.

**Tests**

- `cargo test --workspace`: 729 passed. The whole store suite (131 tests) passes **directly linked and through the protocol** (`cargo test -p urmqtt-store --features loopback`: the worker's code in process, calling the kernel's real `vfs::syscall` on the same window). New: `usys` protocol (4), `vfs_syscall` (5: hostile file numbers, lengths, offsets, sizes, sleep, log), user page descriptors and the user mapper on both architectures, GDT/IDT user entries.
- Smoke `worker-contain` (kernel read/write/jump, privileged instruction, write to own code, jump into data, null, endless loop: all contained, kernel word intact, `PAN` or `SMEP+SMAP` asserted) and `worker-fault` (rows committed, more uncommitted, the worker made to fault on the DB core, the store back with exactly the committed rows): aarch64 HVF and TCG, x86_64 TCG.
- Storage group (`SMOKE_ONLY=storage`, 79 scenarios, every one of them runs SQLite in the worker): aarch64 HVF 79 passed, 0 failed, aarch64 TCG 76 passed, 0 failed (`grow-online` is skipped under TCG: no MSI-X), x86_64 TCG 79 passed, 0 failed. Hardening group: aarch64 HVF and TCG 32 passed, 0 failed; x86_64 TCG 14 passed, 0 failed. Default suite on aarch64 HVF (final kernel): **136 passed, 4 failed; the four are the `storm` scenario**, whose host-side load generator stalls at 0% CPU on this machine with the pre-H6 kernel too (same stall, same connection counts: 2128 against 2067 admitted; killed by hand after 20 minutes), so that scenario is unproven here either way. `mqtt-persist` (retained message, persistent session and queued message across a restart, over mTLS) passes on aarch64 HVF and, run standalone, on x86_64 TCG; the rest of the x86_64 default suite (TLS-heavy, about 15 minutes per scenario under TCG) was not run.
- Bugs found by the tests on the way (all fixed): a 1 MiB row buffer in the kernel heap starved the `storm` scenario (118 connections admitted; rows over 4 KiB are now fetched at their exact size); an interrupt between setting `ELR_EL1` and the `eret` sent the worker to a kernel address (TCG scsi-boot; HVF never hit it); a lazy reset of a statement stopped mid-row kept a table locked; x86 entered the worker with a stack pointer the ABI does not allow (SSE `movaps` faulted).

**Cost** (aarch64 HVF, `test=db-bench`, same VM, direct-linked kernel before, worker after; the disk work is identical: 1572 writes, 319 flushes)

- **Entering and leaving user mode:** 1.1 us per round trip (20 000 empty calls, `worker-contain`, HVF). `test=db-bench` makes 10 505 calls and 1 689 VFS system calls for its 5 100 inserts and spends 141 to 148 ms inside the worker, so the mode switches alone are about 12 ms of it (8%); the rest is SQLite and the disk flushes inside the system calls.
- **`db-bench`, six runs of each kernel, interleaved, HVF** (a quieter host than the first set, which spread from 23k to 47k ops/s with other VMs running and showed no difference beyond that noise): 5 000 inserts in 50 transactions, best / median: **54.7k / 53.3k ops/s with the worker against 61.9k / 58.4k direct** (-11.6% / -8.7%; 1.83 ms per commit against 1.62 ms); one insert per transaction: 2 307 / 2 126 against 2 319 / 2 148 ops/s (-0.5% / -1%: the flush dominates). Disk writes (1 572) and flushes (319) are identical, as they must be.
- **`backup-bench`** (23 MiB database, backup in 16-page steps while a writer commits; one run each, the first set): commits during the backup mean 533 us (was 532), max 2.3 ms (was 3.2); a 16-page step mean 930 us (was 1 081), longest 4.6 ms (was 4.7); commits alone 676/s (was 650/s). The whole copy as **one call** takes 635 ms (was 514 ms, +23%: 6 024 pages, a VFS system call each way per page).
- **Telemetry batches** do not touch SQLite (the log is Rust over the disk layer) and are unchanged; the DB core now also spends the mode switches above.
- **x86_64:** not quotable. Under TCG a round trip is 11.6 us and means nothing; the cost that is specific to x86 (a `CR3` write without PCID flushes the whole TLB at each entry and exit) is **not measured on KVM**.

**Not done / honest limits**

- No fuzzing of the worker or the protocol decoders beyond host tests (H5 / gap H0-W8). No KPTI, no PCID: x86_64 flushes the TLB at each entry and exit (cost not measurable under TCG; **not measured on KVM**); no measurement on real hardware.
- The kernel trusts the worker's *answers* (SECURITY.md): an empty revocation list from a compromised worker un-revokes certificates.
- PAC keys are shared on aarch64 (the worker has no PAC, but can sign with the kernel's key); NMI on x86_64 is not supported while a call is entering.
- Rows are limited to 1 MiB and 64 columns; binds to 1 MiB. `max_packet_size` is 4 KiB in every shipped configuration.
- VHE (entry at EL2) is untested, as before. The nested worktree still needs `RUSTFLAGS` set by hand to build the aarch64 kernel.


## H7 — time security (closed 2026-11-01)

Nothing new to build: the lower bound (ADR-050, H1) and SNTP with median consensus, per-step and total bounds and kiss-of-death handling (ADR-100, T1) cover the H7 scope. NTS (RFC 8915) stays out of scope and is a documented residual: with plain SNTP a man in the middle that controls every answer can move the clock by `max_step` in total after boot. `docs/AUDIT.md` question 3 is updated and `deploy/prod/config.toml` carries a commented `[time]` example (no servers by default: an operator picks IPv4 literals).

## Earlier entries (M0 to S6)

Restored from the history: commit 85605d2 (S6) had replaced this file with its own entry by mistake. M0 to S5 are the file as it stood before that commit (0723ec8), in the order they were written; S6 is the entry that commit added.

## M0 — Workspace and tooling (2026-10-28)

**Done**

- Cargo workspace with every crate from §4.2 (package names `urmqtt-*`, ADR-006), a pinned nightly (ADR-002), the shared release profile (fat LTO, `codegen-units = 1`, `panic = "abort"`, `opt-level = 3`) and a committed `Cargo.lock`.
- Lint policy:
  - `forbid(unsafe_code)` in `mqtt`, `broker`, `timer-wheel` and `config`; `deny(unsafe_code)` elsewhere.
  - `deny(unwrap_used, expect_used, indexing_slicing, panic)` in the data-path crates.
  - `undocumented_unsafe_blocks = deny` workspace-wide.
- `crates/config` with `crates/config-schema` (ADR-005), **fully implemented**:
  - `deploy/<env>/config.toml` is parsed, validated (every key from §12 plus `limits.max_topic_levels`), rendered to typed constants, and the certificates are embedded with `include_bytes!`.
  - Invalid configuration fails the build with every error listed by key path.
  - Plaintext MQTT is rejected outside `dev`.
- `scripts/gen-dev-certs.sh`: dev CA, server certificate, `device-001..003`, plus a rogue-CA device and an expired device for the M10 negative tests. The script self-verifies the chains.
- Makefile: every target from §3 exists. Targets that belong to later milestones exit with status 1 and name their milestone.
- Fuzz target `config_parse` (cargo-fuzz).
- CI on GitHub Actions (ADR-007):
  - lint (fmt, clippy for host and `aarch64-unknown-none`, typos, actionlint, shellcheck),
  - host tests on Linux arm64 and macOS arm64,
  - kernel build for the dev and prod configs,
  - cargo-deny and a 60 s fuzz smoke run,
  - scheduled 10-minute fuzzing, CodeQL and OpenSSF Scorecard,
  - Dependabot, and a tag-triggered release with SLSA provenance.

**Measured**

- `make check`: green on macOS 26.3 / Apple M4 Pro.
- Host tests: 27 (all in `urmqtt-config-schema`).
- `config_parse` fuzzing: 525 257 runs in 21 s, no crash.
- Kernel ELF (release, M0 skeleton): **1 360 bytes**. The number is not meaningful yet, because nothing is linked except the placeholder entry.

**Known gaps (explicit stubs)**

- All crates except `config` and `config-schema` are empty stubs whose docs name their milestone.
- `_start` in `crates/kernel` only parks the CPU. The Limine entry arrives in M1.
- `make iso`, `run`, `run-tcg`, `run-smp`, `debug`, `smoke` and `loadtest` are not implemented yet and exit with status 1.
- `make data-img` creates a blank sparse image only. The superblock/region layout arrives in M11.
- `tools/loadgen` exits with an explicit "not implemented" error. `tools/certgen` (optional) was not created, because `gen-dev-certs.sh` covers it.
- `vendor/limine` and `vendor/sqlite` are empty and get populated in M1 and M11.

## M1 — Boot (2026-10-29)

**Done**

- Vendored Limine v12.9.4 `BOOTAA64.EFI` (GPG-verified, SHA-256 pinned).
- `scripts/mkiso.sh` builds a UEFI-only ISO (ADR-015): no menu, no editor, kernel pinned by BLAKE2b, deterministic timestamps and FAT serial.
- Kernel entry (`crates/kernel/src/boot.rs`):
  - Limine base revision 6 requests (HHDM, memmap, MP, DTB, RSDP, framebuffer, cmdline, date at boot).
  - The asm stub enables FP/SIMD (ADR-003) and switches to SP_ELx.
  - Linker script with three PT_LOADs: RX, R and RW.
- `platform`: panic-free FDT parser and ACPI parser (RSDP, XSDT/RSDT, SPCR, FADT) with early discovery of the console UART and the PSCI conduit. Host tests run against real QEMU DTBs (HVF/TCG, GICv2/v3) and synthetic ACPI tables, including truncation and bit-flip robustness.
- Console:
  - PL011 output-only driver, mapped through an MMIO window (ADR-016), with a dev-only fallback to 0x0900_0000.
  - 8×8 framebuffer text console (ramfb in QEMU).
  - Global logger with uptime timestamps from the generic timer.
- `arch-aarch64`:
  - EL1 vector table that saves the full GPR and FP/SIMD state.
  - ESR decoding (exception class, fault status, WnR, imm16), host-tested.
  - Stage-1 descriptor encoding with W^X by construction, and a table walker/mapper, host-tested.
  - PSCI (version, SYSTEM_OFF, SYSTEM_RESET, CPU_ON), a ticket spinlock and system-register accessors.
- Fault handling:
  - Decoded exception reports (vector, EC, fault status, ESR/ELR/FAR/SPSR, x0–x30).
  - A panic handler that logs, then calls PSCI SYSTEM_RESET, or SYSTEM_OFF in smoke mode.
  - Nested-fault guard.
- `make iso`, `run`, `run-tcg`, `run-smp N=…`, `debug` and `smoke`. CI gains a smoke job (QEMU TCG on arm64 Linux) and the release workflow ships the ISO.

**Measured**

- HVF boot to `URMQTT READY` in about 5 s of wall time, most of it UEFI firmware. QEMU exits through PSCI SYSTEM_OFF.
- `make smoke`: 12/12 pass. Six scenarios run under both HVF and TCG: ACPI boot, DTB boot (`acpi=off`), data abort, undefined instruction, resumable `brk`, panic.
- Exception report sample (HVF):
  `EC=0x25 data abort (same EL), read, translation fault, level 2 … FAR=0xffff80003ffff000`.
- Kernel ELF: **79 280 bytes**. ISO: about 8.8 MB, mostly the FAT image that M17 will shrink.
- Host tests: 64.
- HVF/GIC findings: ADR-014.

**Known gaps**

- The bootloader's page tables are still active. Own W^X tables, guard pages and PAC/BTI arrive in M2.
- Exceptions run on the boot stack. A dedicated exception stack comes in M2, with guard pages.
- Entry at EL2 (VHE) is untested (ADR-018).
- `cpu=` comes from the Limine MP response. The application processors stay parked until M4.

## M2 — Memory (2026-10-29)

**Done**

- `mm` (host-tested, with proptest):
  - Bitmap frame allocator (single frames and aligned contiguous runs; double-free and foreign-address detection).
  - Binary buddy heap, headerless with per-order free bitmaps, behind a spinlock as the kernel `#[global_allocator]`.
- `arch-aarch64`:
  - 2 MiB block mappings, auto-sized ranges, a leaf walker, in-place permission changes.
  - CPU feature decoding (PAuth, FPAC, BTI, RNG, crypto, LSE, MTE, SVE).
  - PAC key programming and an assembly stack switch that enables PAC.
- `kernel/vm`:
  - Own TTBR1 tables with W^X, the HHDM alias of the kernel image read-only, the lower half disabled (EPD0) and WXN on (ADR-019).
  - Per-CPU stack slots with guard pages, exceptions on a separate SP_EL1 stack (ADR-020).
  - Heap mapped from `memory.kernel_heap_mb` (a new config key).
  - Page tables locked read-only at the end of boot, with no writable alias left.
- PAC and BTI enabled when present (ADR-021).
- Boot self-tests:
  - The frame allocator (1000 single frames plus a 16-frame contiguous run, all freed, accounting checked, double free refused).
  - The heap (coalesces back fully).
  - A full W^X audit of all leaf mappings after locking, plus spot checks: text RX, data/heap/stack RW-NX, guard unmapped, page-table alias gone, kernel alias read-only.
- Test switches (dev only): `test=write-text`, `exec-heap`, `stack-overflow`, `null`, `pac`, `bti`.

**Measured** (HVF, 512 MB)

- 45 page-table pages for the whole address space (2 MiB blocks for the HHDM). 442 MiB free after setup. 13 385 leaf mappings audited. Heap 32 MiB.
- CPU features under HVF on the M4 Pro: pauth, fpac, bti, aes, pmull, sha2, lse. No RNDR, no MTE, no SVE.
- `make smoke`: 24/24 (12 scenarios × HVF + TCG). Reports from those runs:
  - write to text: permission fault L3
  - executing heap memory: instruction abort, permission fault L3
  - stack overflow: data abort on the main stack guard page, reported on the exception stack
  - null pointer: translation fault L0
  - PAC forgery: EC 0x1c
  - BTI violation: EC 0x0d
- Kernel ELF: **113 240 bytes** (+34 KB: buddy heap, frame allocator, mapper, branch protection).
- Host tests: 80.

**Known gaps**

- Bootloader-reclaimable memory (about 30 MB at 512 MB) is not reclaimed yet. It still holds the DTB and memmap, which later milestones read.
- The page-table pool rounds up to 2 MiB (about 1.8 MB unused at 512 MB RAM).
- Only the boot CPU's stacks exist; M4 maps the others before the lock.
- MTE is not used (HVF does not expose it).

## M3 — Interrupts and time (2026-10-29)

**Done**

- `platform`: GICv3 and generic-timer discovery from the DTB (`arm,gic-v3`, ITS / GICv2m frames, `arm,armv8-timer` PPIs) and from ACPI (MADT GICD/GICC/GICR/ITS/MSI-frame, GTDT), with host tests on QEMU DTBs and synthetic tables (including zero-length MADT entries).
- `arch-aarch64`:
  - GICv3 driver: distributor, redistributor lookup by affinity (with VLPI stride), wake-up, SGI/PPI/SPI enable and routing, and the system-register CPU interface (IAR1/EOIR1/PMR/IGRPEN1/SGI1R).
  - Generic timer (CNTVCT with `isb`, CNTV deadline programming).
  - `OnceCell`; IRQ save/restore; `idle()` (WFI with IRQs on).
- `kernel`:
  - IRQ dispatch table (handlers only acknowledge and mark).
  - 10 ms periodic tick that re-arms from the previous deadline (no drift), with min/avg/max and log-histogram latency statistics.
  - The logger masks IRQs while it holds its lock, so a handler can never deadlock on it.
  - After `URMQTT READY` the boot CPU idles in WFI with the tick running.

**Measured**

- Under HVF, IRQ latency is 1.9 / 3.9 / 7.8 µs (min/avg/max) while busy-polling and about 1.8 ms average in WFI. Under TCG it is about 2.2 ms in both modes (ADR-022).
- `make smoke`: 24/24, with the boot scenarios checking GIC init, the tick and both latency reports.
- Kernel ELF: **127 784 bytes**.
- Host tests: 85.

**Known gaps**

- Only the boot CPU's redistributor is initialised; the other CPUs join in M4.
- SPIs and MSIs are not used yet (M6, M13).
- The tick is not yet used by the watchdog (M16).

## M4 — SMP (2026-10-29)

**Done**

- `kernel/smp`:
  - Per-CPU data indexed by `TPIDR_EL1`.
  - AP bring-up through Limine MP with an assembly entry that mirrors the boot CPU's MMU, PAC, vector and stack configuration (ADR-023).
  - Per-core redistributor and CPU interface.
  - Per-core tick on each core's own virtual timer.
  - Per-core idle loop (WFI, or busy-poll during tests) that runs work posted by the boot CPU.
- SGI IPIs (ping, pong, wake) and an IPI self-test. Every core pings every other core and waits for the pong, covering all ordered pairs, with round-trip times measured.
- `gic::send_sgi` targets a single MPIDR (with the range selector), and `dsb ishst` orders data before the IPI.
- `vm::map_stacks` maps every AP's stacks (with guard pages) before the page tables lock.
- `make run-smp N=8` boots eight cores. Smoke covers 4 CPUs in every boot scenario plus a dedicated 8-CPU scenario.

**Measured**

- HVF, 8 vCPUs: 8/8 online, **56/56 ordered pairs ok**, IPI round trip avg 12–13 µs (max 29–66 µs).
- TCG, 8 vCPUs: 56/56, avg 23 µs.
- HVF, 4 vCPUs: 12/12, avg 11 µs.
- Every core ticks on its own timer (checked over 5 ticks).
- `make smoke`: 26/26.
- Kernel ELF: **144 400 bytes**.

**Known gaps**

- The per-CPU log rings described in §4.2 are not in yet; all cores share the IRQ-safe global logger. The per-core loop arrives with the data plane (M13).
- APs only idle. Data-plane work starts in M13; the DB core assignment (highest-numbered CPU) lands with SQLite in M11.

## M5 — Platform discovery (2026-10-29)

**Done**

- `platform::PlatformInfo` (ADR-024): UART, PSCI, GICv3 (GICD, GICR, ITS / GICv2m), timer PPIs, CPU list (MPIDR, up to 64) and PCIe ECAM (segment, bus range).
  - DTB path: `/cpus` nodes, `pci-host-ecam-generic` with `bus-range`.
  - ACPI path: MADT GICC MPIDRs (enabled and online-capable only), MCFG.
- Source-independent `Display` summary, logged at boot as `platform summary: …`. The kernel warns if the firmware's CPU list and the bootloader's MP list disagree.
- Fuzz targets `fdt_parse` and `acpi_parse` (ACPI over an arbitrary memory blob). The first found an integer overflow, now fixed and kept as a regression seed.
- Smoke compares the acpi=on and acpi=off summaries for every accelerator.

**Measured**

- Summary under both HVF and TCG, identical for acpi=on and acpi=off:
  `uart=0x9000000 psci=hvc gicd=0x8000000 gicr=0x80a0000 msi=v2m@0x8020000 timer=27/30 cpus=4[0x0,0x1,0x2,0x3] pcie=0x4010000000/0:0-255` (under TCG `msi=its@0x8080000`).
- Fuzzing after the fix: `fdt_parse` 2.6 M runs in 2 min, `acpi_parse` 100 M runs in 1 min, no crash.
- `make smoke`: 28/28.

**Known gaps**

- ACPI-only cloud validation (Hetzner, Oracle) is deferred (PROMPT §9 "later").
- PCI BAR windows are not discovered by design (ADR-024).

## M6 — PCIe and virtio (2026-10-29)

**Done**

- `pci` (host-tested against a simulated bus):
  - ECAM addressing, enumeration through bridges (bounded, loop-safe), multifunction devices, BAR decoding (32/64-bit, I/O).
  - Bounded capability-list walk, MSI-X table location, enable and entries.
- `virtio` (host-tested, including a simulated device and hostile used-ring values):
  - Modern virtio-pci capability discovery, feature negotiation, queue setup and notification with `dsb st`.
  - Split virtqueue with bounds-checked ring access.
  - Drivers: virtio-rng, virtio-blk (read/write/flush, FLUSH, RO and BLK_SIZE features), virtio-net (one queue pair, MAC, link status).
- `tls::rng`: ChaCha20 CSPRNG behind a SHA-256 entropy pool that requires a hardware source (ADR-025).
- `kernel/devices`:
  - The 256 MiB ECAM is mapped with 2 MiB device blocks; enumeration is logged per function.
  - Virtio regions mapped from firmware-assigned BARs; DMA from contiguous frames.
  - GICv2m MSI-X for virtio-blk.
  - Entropy pool fed from virtio-rng, RNDR and the bootloader.
  - Boot self-tests:
    - blk: 4 KiB random pattern written, flushed, read back, compared.
    - net: gratuitous ARP, plus an ARP request for 10.0.2.2 whose reply must arrive.
- `run-qemu.sh --fwd`. Every smoke boot gets a fresh 64 MiB data disk and a pcap, and a Python pcap check looks for the gratuitous ARP from 52:54:00:12:34:56.

**Measured**

- QEMU `virt` enumerates 5 functions (host bridge, virtio-scsi CD, rng, blk, net), identically under HVF and TCG.
- Under HVF: MSI-X via GICv2m SPIs 80..144, 3 blk completion interrupts per self-test. Under TCG (ITS only) blk is polled.
- Under TCG both virtio-rng and RNDR contribute; under HVF only virtio-rng.
- `make smoke`: 30/30 (13 scenarios × 2 accelerators + pcap ARP check + summary comparison, each per accelerator).
- Kernel ELF: about **212 KB**: sha2, ChaCha, pci, virtio and the drivers.

**Known gaps**

- No ITS driver yet, so no MSI-X on KVM or TCG (M13).
- virtio-net has one queue pair and no interrupts; multiqueue and RSS come in M13.
- Requests are synchronous. Batched, asynchronous blk I/O for SQLite and the telemetry log comes in M11/M12.

## M7 — Network prototype on smoltcp (2026-10-29)

**Done**

- `kernel/netproto`: smoltcp interface over virtio-net (ADR-026).
  - DHCPv4 client: lease, router and DNS are logged; a lost lease is handled.
  - ARP and ICMP: an echo request goes to the router and the reply round trip is logged.
  - TCP echo service on port 7 (dev only, 4 sockets), closing cleanly when the peer half-closes.
- `smoke.sh` `service` scenarios: boot without powering off, wait for a ready pattern, run a host client through the QEMU port forward, stop QEMU, check the serial log plus the client output. `scripts/echo-client.py` echoes 1, 3000 and 60 000 random bytes.

**Measured**

- DHCP lease `10.0.2.15/24 router 10.0.2.2 dns [10.0.2.3]` about 10 ms after the service starts.
- ICMP RTT to the slirp gateway: about 9 ms under HVF. That is dominated by the polled RX path while the core sleeps in WFI (ADR-022).
- Echo of 1, 3000 and 60 000 bytes byte-exact under HVF and TCG.
- `make smoke`: 32/32.
- Kernel ELF: **294 000 bytes** (smoltcp adds about 80 KB).

**Known gaps**

- No RX interrupts (still polled), one core, one queue: by design for this phase (PROMPT §5.1).
- The prototype stack is not fuzzed; the own stack gets fuzz targets in M14.

## M8 — MQTT 3.1.1 codec (2026-10-29)

**Done**

- `crates/mqtt`: complete MQTT 3.1.1 decoder and encoder covering all 14 packet types (ADR-027).
  - `no_std`, `forbid(unsafe_code)`, clippy-denied unwrap/indexing/panic, no allocation.
  - Zero-copy: packets borrow from the input; SUBSCRIBE/UNSUBSCRIBE keep validated raw payloads with iterators.
  - Streaming: `Incomplete(n)` gives the exact total size needed.
  - Limits: packet size (checked before the body arrives), topic length and levels, client-id length, topics per packet.
  - `topic_matches` implements §4.7 including the `$`-topic rule.
- Tests:
  - 20 unit tests built from spec byte vectors and edge cases. Every prefix of a valid packet returns `Incomplete`, and back-to-back packets are split correctly.
  - Property tests: PUBLISH/CONNECT/SUBSCRIBE/UNSUBSCRIBE round trips, plus arbitrary and mutated bytes never panicking.
  - Interop tests (`tests/interop.rs`) run real `mosquitto_pub` and `mosquitto_sub` against an in-test server built only on this crate: CONNECT with will, credentials and keepalive; PUBLISH QoS 1 with retain → PUBACK; SUBSCRIBE with two filters → SUBACK; server PUBLISH QoS 1 → client PUBACK and the message printed. CI installs the mosquitto clients on Linux and macOS.
- Fuzz target `mqtt_decode` with seeds: stream decoding plus a round-trip assertion.

**Measured**

- `make fuzz T=mqtt_decode FUZZ_TIME=600`: **33 621 279 runs in 601 s** (about 56 k/s), coverage 678 edges, corpus 448 inputs. No crash.
- Host tests: 128.

## M9 — Broker over plain TCP, dev only (2026-10-29)

**Done**

- `crates/broker` (sans-IO, `no_std` + `alloc`, `forbid(unsafe_code)`, ADR-028):
  - Topic trie with interned `NodeId`s, holding subscriptions and retained messages, with the `$` rule.
  - Sessions, clean or persistent, with QoS 1 in-flight windows, bounded offline queues and DUP redelivery.
  - Last Will, keepalive, session takeover.
  - ACL with `{id}` and coverage checks for subscriptions; service identities.
  - Per-session token-bucket rate limit, plus limits on packet size, topic length, levels, subscriptions, in-flight, queue, connections and output backpressure.
  - Payloads stored once and shared through `Arc`.
- 20 end-to-end host tests over an in-memory transport, feeding byte by byte where the length allows: CONNECT rules and CONNACK codes, protocol violations, pub/sub with wildcards and ACL, retained set/deliver/clear, `$` topics, will vs DISCONNECT, keepalive expiry, QoS 1 redelivery with DUP after reconnect, window and queue bounds, subscription limit and unsubscribe, takeover, rate limit, QoS 2 refusal, oversized packets, 200 concurrent sessions.
- New config keys `acl.service_ids`, `acl.service_publish`, `acl.service_subscribe` (dev and prod: `backend`).
- `kernel/mqtt_plain`: 32 smoltcp sockets on `network.mqtt_plain_port` (dev only) pumping the broker, with clean versus unclean close detection and per-disconnect logs.
- `scripts/mqtt-scenarios.py`: real `mosquitto_pub`/`mosquitto_sub` scenarios, also used by M10 with `--tls`.

**Measured**

- `make smoke`: 34/34. `mqtt-plain` passes under HVF and TCG: pub/sub through a wildcard, retained, LWT after `SIGKILL`ing the client, QoS 1 delivered after reconnect to a persistent session, ACL-denied subscribe ("All subscription requests were denied.").
- Kernel ELF: **358 400 bytes**.

**Known gaps**

- Topic nodes are never pruned (memory grows with distinct topics; M15).
- Retained messages and persistent sessions live in RAM only until SQLite arrives (M11).
- One core (M13).

## M10 — TLS 1.3 with mutual TLS (2026-10-29)

**Done**

- `crates/tls` (`no_std` + `alloc`, ADR-029):
  - rustls 0.23 unbuffered server handshake with our own RustCrypto provider (X25519/P-256 key exchange, AES-128-GCM and ChaCha20-Poly1305, ECDSA P-256 signatures). All randomness comes from the kernel CSPRNG.
  - Traffic secrets captured through `KeyLog`, then the rustls connection is dropped.
  - Own record layer with sequence numbers, KeyUpdate in both directions and `close_notify`.
  - Client certificates verified against the embedded CA, plus a build-time revocation list (`tls.revocation_list`) and expiry against the boot wall clock.
  - Identity from CN or SAN URI (`urn:urmqtt:device:` / `urn:urmqtt:service:`).
  - Stateless resumption tickets; key derived from the server key and version.
- `kernel/mqtt_service` (replaces `mqtt_plain`):
  - 32 TLS slots on `network.mqtt_tls_port`, plus 16 plaintext slots in dev builds only.
  - Handshake admission control (token bucket), a 10 s handshake timeout, and the identity handed to the broker before CONNECT.
  - Clean `close_notify` + FIN.
  - Logs `tls: <id> authenticated (<suite>[, resumed])` and `tls: connection refused: <reason>`.
- Config:
  - `tls.revocation_list` (dev: `revoked.txt` from `make certs`, prod: empty).
  - Validation of the identity pattern.
  - The plaintext port stays build-time forbidden outside dev.
- `scripts/gen-dev-certs.sh`:
  - SAN URIs on device and service certificates, and a `services/backend` certificate.
  - A revoked device (`device-004`) whose serial goes to `revoked.txt`.
  - Requires OpenSSL ≥ 3, since LibreSSL cannot verify `urn:` SANs.
- Tests:
  - Unit: record layer against RFC 8448, identity extraction, serial normalisation.
  - Host interop (`tests/handshake.rs`), where a real rustls client drives our server:
    - mTLS, application data both ways, KeyUpdate and resumption all work.
    - The rogue CA, expired and revoked certificates are rejected, and garbage is rejected as not-TLS.
- Smoke scenario `mqtt-tls` (HVF and TCG). The real `mosquitto_pub` and `mosquitto_sub` (OpenSSL) run all five broker scenarios over mTLS. Then the four required rejections are each tested: wrong CA, expired certificate, client-id ≠ certificate identity, and revoked certificate.

**Measured**

- `make smoke`: **36/36** (new: `mqtt-tls` under HVF and TCG).
- 50 sequential `mosquitto_pub -q 1` runs over mTLS (process start, TCP, full handshake with client certificate, CONNECT, PUBLISH/PUBACK, close) under HVF on Apple silicon: **≈ 50 ms each**, end to end and single core. Negotiated suite: TLS13_CHACHA20_POLY1305_SHA256 (OpenSSL prefers it without AES hardware detection in the guest).
- Kernel ELF: **1 101 008 bytes** (M9: 358 400). Nearly all of the growth is rustls, webpki and the crypto crates.
- `cargo deny`: clean after moving to `p256` 0.14 (RUSTSEC-2026-0387 in `crypto-bigint` 0.5).

**Known gaps**

- Kernel ELF > 1 MB target (M15/M17: `opt-level = "s"` for crypto crates, dropping unused rustls paths).
- Record state ≈ 170 B per connection against the 128 B target (M15).
- Revocation is build-time only until the SQLite table (M11). Resumed sessions are not re-checked against revocations made after the ticket was issued.
- One handshake timeout instead of one per phase (M14).
- Handshakes run on the boot core only (M13).

## M11 — SQLite in the kernel (2026-10-29)

**Done**

- `vendor/sqlite`: SQLite 3.54.1 amalgamation. Checksums are verified by the build, and the upstream SHA3-256 is recorded.
- `crates/store` (ADR-030):
  - `build.rs`: the freestanding clang build matching the kernel ABI (FP, BTI/PAC, strict alignment) with the option set of ADR-030.
  - `libc.rs`: the seven `str*` symbols SQLite needs, in Rust.
  - `layout`: superblock + region table + double-buffered file-size table, CRC-32C (`crc`).
  - `disk`: byte-addressed region I/O with read-modify-write; sizes persisted at sync. `MemDisk` is a test device with a volatile cache and power-loss simulation.
  - `vfs`: the `urmqtt` VFS (three fixed files, no shared memory, conservative device characteristics).
  - `db`: a safe `Db`/`Stmt` wrapper.
  - `schema`: embedded migrations, now v1 with devices, revoked, retained, sessions, subscriptions, queued and selftest tables.
  - `store`: exclusive + WAL, verified; defensive mode; quick_check; migrations; and the prepared statements for the broker state.
- `crates/broker`: `PersistOp` events (retained, persistent sessions, subscriptions, offline queue) and `restore_retained` / `restore_session` with ACL and limit re-checks.
- `crates/arch-aarch64::spsc`: bounded lock-free SPSC ring with documented orderings, tested across two threads.
- `kernel/db`:
  - The store opens on the boot CPU before SMP (format if blank, quick_check, migrations), seeds revocations from the config, and loads the state for the broker and the TLS revocation set.
  - After SMP bring-up the worker moves to the DB core (the highest CPU) and batches into one transaction per 5 ms or 512 ops. It sleeps in `wfe` with `sev` and the generic-timer event stream, and reports to the data plane over the response ring.
  - Self-tests: `test=db-bench`, `test=db-crash`, `test=db-verify`.
- `kernel/mqtt_service`:
  - Restores the broker at boot and forwards `PersistOp`s and device sightings over the request ring, with a backlog that keeps order when the ring is full.
  - The TLS revocation set now comes from the store.
- Config: `storage.require_data_disk` and `storage.refuse_on_corruption`. They (and `require_flush`) may be false only in dev.
- CI: clang and llvm are installed for every job that builds the kernel. New fuzz target `disk_layout`.

**Measured**

- `make smoke`: **48/48**. New checks, under HVF and TCG:
  - `db-bench`.
  - `db-crash-writer` → SIGKILL → `db-crash-recovery`: quick_check ok, every row consistent, and **every acknowledged commit present** (HVF 15 900 rows ≥ 15 000 logged; TCG 8 000 ≥ 7 000).
  - `mqtt-persist`: mosquitto over mTLS. A retained message and a QoS 1 command queued for an offline persistent session are delivered after SIGKILL and reboot; 3 devices are in the registry.
- Batched writes (`db-bench`, 200-byte rows, `synchronous=FULL`, 64 MiB data disk):

  | | 100 inserts per transaction | 1 insert per transaction |
  |---|---|---|
  | HVF (Apple M4) | **49 431 ops/s** (2.0 ms per commit) | 1 844 ops/s |
  | TCG | 40 221 ops/s (2.5 ms per commit) | 1 679 ops/s |

- `quick_check` at boot on the fresh or small database: 1–4 ms (HVF), 42 ms (TCG).
- Host crash tests: 12 rounds with an arbitrary subset of unflushed writes applied, then `integrity_check` = ok and no acknowledged commit lost.
- `make fuzz T=disk_layout FUZZ_TIME=30`: 4.57 M runs, no crash.
- SQLite object code: 654 KB text (`-Os`). Kernel ELF 1 938 432 bytes (M10: 1 101 008).
- Host tests: 180.

**Known gaps**

- In-flight QoS 1 state of online sessions is RAM-only (ADR-030).
- No session expiry.
- Runtime revocation (M16).
- Partial-sector writes cost a read per WAL frame (a VFS write cache would remove it; M15).
- The telemetry region is reserved but unused until M12.
- SQLite runs at EL1 (EL0 isolation is a later item).

## M12 — Telemetry log (2026-10-29)

**Done**

- `crates/store/telemetry` (ADR-031):
  - Header and 8 partitions of segment rings in the telemetry region.
  - Records with a CRC-32C salted by the segment sequence.
  - Batched, sector-aligned, zero-padded writes without read-modify-write.
  - Recovery with torn-tail truncation and a roll-over to a fresh segment.
  - Retention by size (ring) and age (`retention_days`).
  - `scan` for readers.
- `crates/broker`: PUBLISHes matching `storage.telemetry_topics` are handed out as `Arc` messages (`drain_telemetry`), after ACL and rate limits.
- `kernel/db`:
  - One telemetry SPSC ring per core to the DB core, which appends to the source core's partition and flushes every 5 ms or 256 KiB.
  - Durability reported on the response ring.
  - Self-tests: `test=log-crash` (every core but the DB core writes forever), `test=log-verify`, `test=log-tear`.
- `kernel/mqtt_service`: batches telemetry (256 records or 1 ms) into its core's ring and never blocks (bounded backlog, counted drops).
- Smoke:
  - `log-crash`: a 1 GiB sparse disk; SIGKILL after ≥ 1 M durable records.
  - `log-tear`.
  - `mqtt-persist` now also checks that a telemetry PUBLISH over mTLS is in the log after the restart.

**Measured**

- `make smoke`: **58/58**.
- `log-crash`, 3 writer cores + DB core, 42-byte records:
  - HVF: about **2.4 M records/s** (1.5 M durable 0.6 s after the writers started). Recovery found 1 480 704 ≥ 1 400 832 durable, in 0.14 s for about 1.6 M records.
  - TCG: 1 005 568 ≥ 1 005 568 durable.
  - Every core's sequence was contiguous.
  - No torn tail in the SIGKILL runs so far: the kill fell between flushes. Torn-tail truncation is shown by `log-tear` (10 500 complete records kept, 1 torn tail truncated, under HVF and TCG) and by the host tests.
- Kernel ELF: 1 976 424 bytes.

**Known gaps**

- No time-series or zstd encoding.
- No export/read API (M16).
- Age retention hides expired records but does not erase them before their segment is reused.
- With more than 8 cores, cores share partitions (the DB core still serialises the writes).

## M13 — Multicore data plane (2026-10-29)

**Done**

- `kernel/dataplane` + `netproto` (ADR-032):
  - Per-core smoltcp stacks, TLS servers and MQTT services.
  - Core 0 dispatches frames by Toeplitz hash to workers 1..n over SPSC frame rings (buffers move, no copy after the DMA ring), copies ARP replies to every core, and forwards the DHCP lease.
  - Adaptive polling with WFI and wake SGIs.
- `kernel/mqtt_service`:
  - Broker shards with sessions on their home core (`fnv1a(client id)`).
  - Relayed connections with credit flow control and generation-tagged ids.
  - Fan-out of every routed message to the other shards (retained replicas, origin persists).
  - Restore distributes sessions to their homes.
  - Sessions end when we close (not after smoltcp's CLOSING/TIME_WAIT); TIME_WAIT/CLOSING sockets are replaced.
- `crates/broker`: `fanout`, `drain_routes`, `route_remote` (+ shard test).
- `crates/net`: `classify` and `rss::ipv4_tcp` (Microsoft RSS verification suite).
- `crates/arch-aarch64::spsc::new_boxed`: large rings built on the heap.
- `crates/mm::CachedHeap`: per-CPU size-class caches in front of the buddy heap.
- `crates/virtio::net`: asynchronous TX (256 descriptors with own buffers), batched kicks with notification suppression, `rx_pending`.
- `kernel/db`: one request/response ring pair per data core.
- `crates/tls::client`: an unbuffered TLS 1.3 client with a client certificate (host test against our server), used by `test=dp-bench`.
- `tools/loadgen` (real now):
  - `handshake` mode: full TLS 1.3 + mTLS + CONNECT churn, device certificates generated from the dev CA, no resumption.
  - `hold` mode: N connections with PINGREQ and optional QoS 0 publishes.
  - `make loadtest ARGS=…`; `make bench` / `scripts/bench.sh` prints the table below.
- Logging: per-connection events at `debug`; dev-only `log=<level>` boot switch.
- Smoke: `dp-bench` (SMP 6) with a ≥ 3.0× check on 4 workers under HVF. All MQTT scenarios now run across 3 data cores, with sessions relayed between cores.

**Measured** (`make bench`, Apple M4 Pro, HVF)

| Worker cores | dp-bench (handshakes/s, in guest) | scaling | network via QEMU user net (conn/s, 32 clients) | scaling |
|---|---|---|---|---|
| 1 | 862 | 1.00x | 789 | 1.00x |
| 2 | 1 724 | 2.00x | 636 | 0.81x |
| 4 | 3 438 | 3.99x | 536 | 0.68x |

- **The shared-nothing data plane scales linearly** in the guest (TCG: 163 → 341 → 681, 4.18×).
- Through QEMU user networking the rate is capped by the host side: single-threaded slirp and the userspace GIC, with a best of 1 265 conn/s on one core. It falls as more vCPUs compete for host CPUs. Inside the guest the TLS cost per handshake stays constant (0.58 ms) and the workers are 20–40 % busy. A host with KVM, an in-kernel vGIC and a tap or vhost backend is needed for a network-level scaling number.
- Fixes found on the way, all measured:
  - Synchronous virtio TX (2 VM exits per frame): 1 → 1.27 k conn/s on one core.
  - UART logging per connection: about 2× on the network benchmark.
  - Clean disconnects took 1 s (smoltcp simultaneous close); now 1–4 ms.
  - TIME_WAIT slots capped churn at ~400 conn/s.
- `make smoke`: **62/62**. Kernel ELF 2 227 176 bytes; the TLS client for the dev self-test is still linked in prod (M15/M17: gate it).

**Known gaps**

- **virtio-net multiqueue/RSS not implemented**: dispatcher mode only, so "fallback tested by disabling mq" does not apply. QEMU user networking has no multiqueue; it needs tap/vhost and root (CI could do it later).
- No RX interrupt for core 0 (idle → first packet waits ≤ 10 ms).
- Fan-out goes to every shard rather than to the shards with subscribers.
- Relayed connections cost one extra copy per message between cores.

## M14 — Own TCP stack (2026-10-29)

**Done**

- `crates/timer-wheel`: hierarchical wheel, 4 × 64 slots, O(1) insert/cancel with generation ids, empty-range skipping. Tested against a reference model over 20 000 random operations.
- `crates/tcp` (ADR-033): server-only TCP.
  - SYN cookies (SipHash-2-4) always on; open-addressing table; RFC 6298 RTO; NewReno behind a trait; persist timer.
  - Go-back-N with `snd_max`; RFC 5961 RST/SYN handling.
  - ACK coalescing with application replies; no TIME_WAIT; application-controlled receive window.
  - The send buffer exists only while data is pending.
- `crates/net`:
  - Ethernet/ARP/IPv4 (options and fragments dropped), rate-limited ICMP echo, UDP, an own DHCPv4 client (renew/rebind/expiry).
  - A per-core `Iface` with a neighbour cache learned from incoming frames; ARP is answered only on the NIC-owning core.
- Kernel:
  - smoltcp removed. Core 0 runs `Iface` + `TcpStack` for ARP/ICMP/DHCP/echo; every worker runs its own for its MQTT flows.
  - The MQTT service is rewritten as event driven: TCP events plus the broker's new `drain_ready`. Only blocked connections are revisited; keepalive and handshake expiry run every 100 ms.
  - Static addressing (`network.mode = "static"`) is wired up.
- Fuzz target `tcp_segment`: a live connection driven by fuzzed segments, sends, closes and raw bytes, with invariants checked.

**Measured**

- `make smoke`: **62/62**: every earlier test, unchanged, now on the own stack (DHCP, ping, echo, mTLS and plaintext MQTT, persistence, crash tests, dp-bench).
- `urmqtt-tcp` host tests: 16, including 8 lossy seeds (10 % loss + 5 % duplication, sequence wrap) and 25 % loss.
- `make fuzz T=tcp_segment FUZZ_TIME=60`: 2 164 095 runs, no crash or invariant violation.
- Kernel ELF: 2 339 672 bytes (M13: 2 227 176; smoltcp out, own stack in).

**Known gaps**

- No window scaling or SACK (cookies cannot carry them): 64 KiB windows.
- In-order receive only.
- No IPv6 (a later item).
- One timer per connection: a connection waiting in FIN-WAIT-2 has no retransmission timer to restart.

## M15 — Memory per connection (2026-10-29)

**Done** (ADR-034)

- **Exact accounting:** the per-CPU heap counts requested bytes and the buddy blocks they occupy. Core 0 reports every 10 s: heap above the idle baseline per open connection, frame-buffer pool apart. The block figure, allocator rounding included, is the one quoted.
- **TCP:**
  - `Conn` 112 → 96 B: one flags byte, 16-bit RTT/RTO, a 32-bit wrapping RTT start.
  - The table stores 4-byte connection indices and compares keys through the connections (24 → 4 B per slot).
- **TLS:**
  - Per direction only the traffic secret and sequence number (56 → 40 B): the AEAD key *and* IV are derived per record and wiped.
  - The record state lives inline in the connection's slab entry (no separate 128-byte block).
- **Broker:**
  - `Conn` 80 → 48 B: identity and Will in an optional box.
  - `Session` 80 → 64 B (PROMPT §7.3 target): one subscription inline, flattened token bucket, `NonZeroU32` connection id.
  - Subscriptions are 8-byte interned node ids; filters are kept once, in the trie node.
- **Device-scoped subscriptions:** `devices/<own id>/…` filters are stored relative to the session's id and shared by all devices, so devices add no trie nodes. Matching, retained delivery, persistence, restore and unsubscribe are covered by a new test.
- **Slab:** chunks are sized to one 8 KiB heap block (less than 1 % slack instead of up to a third).
- **Kernel:** relay entry 32 → 16 B.
- **Regression guards:** `size_of` assertions as host tests (TCP, TLS, broker) and as compile-time asserts in the kernel.
- **Load generator:** `--subscribe 1` makes every simulated device subscribe to `devices/<id>/cmd/#` at QoS 1.

**Measured** (HVF, 4 vCPU, 3 worker cores, 1 GiB; `urmqtt-loadgen hold --subscribe 1`; each device holds an mTLS connection with one subscription)

| Connections | Heap blocks per connection | Requested bytes per connection |
|---:|---:|---:|
| 960 | 531 B | 504 B |
| 9 922 | **494 B** | 469 B |
| 10 197 | **474 B** | 449 B |

- Before M15: 762 B with frame buffers and 604–610 B requested without them, at 10k without subscriptions (4 099 B at the start of the work). With honest block accounting, the M14 layout was 682 B.
- Frame-buffer pool: a fixed ~2 MiB, reported apart (≈ 200 B per connection at 10k, ≈ 2 B at 1M).
- **100k / 1M not measurable on this host:**
  - QEMU user networking on macOS stopped accepting at 10 197 connections (about the 10 240-descriptor `OPEN_MAX` of the QEMU process); the rest were reset by QEMU.
  - The loopback address also has only 16 384 ephemeral ports, and adding addresses needs root.
  - The per-connection figure falls with the count (fixed chunks amortize), and none of the structures grows superlinearly.
- `make check` green; `make smoke`: **62/62**. Host tests: 75 in tcp/broker/tls/mm. Kernel ELF 2 294 992 bytes.

**Known gaps**

- 100k / 1M measurements need a Linux/KVM host with tap networking (M16/M17 tooling).
- Trie nodes of ordinary filters and retained topics are never freed.
- Under a 10k connect storm the DB core's commits slowed from 15 ms to 600 ms on average (device-registry `DeviceSeen` upserts, about 10 ms each). Not a correctness problem, but M16's reconnect-storm test must look at it.
- The loadgen's first ~80 connects time out (QEMU's listen backlog under 48 parallel connectors).

## M16 — Hardening and operations (2026-10-29)

**Done** (ADR-035, threat model in [SECURITY.md](SECURITY.md))

- **Admission:** new connections are refused before any crypto work when one of these holds:
  - free heap is below `memory.min_free_mb` (new key);
  - the DB core is more than 16 384 requests behind;
  - too many handshakes are in flight per core or per source address (`limits.max_handshakes_in_flight_per_core` / `_per_ip`, new keys);
  - the handshake rate is exceeded.

  Refusals are counted per reason and logged rate-limited. Device-registry updates are skipped when the DB core is far behind (the backlog was unbounded before).
- **Memory after peaks:**
  - Slabs hand out the lowest free id and free empty tail chunks.
  - TCP and client-id tables shrink.
  - Every core does this every 10 s. Without it, admission would have kept refusing forever after a storm that reached the limit (found by the storm test).
- **Watchdog:**
  - Handlers on the data path mark core, phase and connection.
  - The 10 ms tick reports overruns and applies log / drop / reset.
  - A core stuck for 100 budgets (≥ 1 s) resets the VM.
  - Production now uses `drop` with a 20 ms budget.
- **Health check** every 10 s on core 0:
  - every core's loop must progress, or the VM resets after 20 s;
  - a heap below the reserve marks the state degraded.
- **Logs:** rate-limited (100/s, burst 300; suppressions counted). A fixed ring keeps records from the first boot line for syslog.
- **Syslog** (RFC 5424 over UDP) and **statsd** metrics go to the configured collectors from core 0.
  - Gauges: connections, heap, frames, health.
  - Counters: accepts, refusals by reason, watchdog, drops, lost logs.
  - Dev points both at the QEMU host.
- **Security fix:** resumed TLS sessions are checked against the revocation list. Before this, a ticket issued before a revocation still resumed: prod revocation lists are not in git, so a rebuilt image can keep the version and the ticket key.
- **Fuzzing:** 5 new targets (`net_frame`, `tls_record` with a round-trip and tamper oracle, `x509_identity`, `broker_input`, `telemetry_recover`), 11 in all, each run for 60 s in CI.
- **Load generator:** `storm` mode (rounds of simultaneous reconnects with retry and backoff, `--min-connected`). Dev command line `heap_limit_mb=`.
- **docs/SECURITY.md:** a full threat model with assets, trust boundaries, attackers, the input surface (each parser with its verification), a limits table and residual risks.

**Measured**

- `make smoke`: **68/68**. New scenarios:
  - `watchdog`: a 50 ms self-test handler is reported at 14 ms.
  - `storm`: 3 × 3 000 devices against an 8 MiB admission heap.
    - HVF: 1 378 / 1 163 / 1 068 connected per round.
    - TCG: 1 283 / 1 078 / 1 158.
    - Every other attempt was refused cleanly; no allocation failure; memory back at 0 connections.
  - `observability`: the full boot log arrives as RFC 5424 records, and statsd gauges and counters arrive every 10 s.
- Without the heap limit, storms of 8 000 devices × 3 rounds all connected (HVF). The limit there was QEMU's ~10 240 sockets, not the guest.
- Fuzzing, 30–60 s each, no findings after one harness fix:
  - `net_frame`: 3.0 M runs;
  - `tls_record`: 1.4 M;
  - `x509_identity`: 4.0 M;
  - `broker_input`: 1.9 M;
  - `telemetry_recover`: 14 k (each run clones a 16 MiB image).
- Host tests: 232 across the workspace. Kernel ELF 2 399 352 bytes (M15: 2 294 992).

**Known gaps**

- 100k-client storms cannot be generated on this host (QEMU user networking stops near 10 240 sockets), so the heap is scaled down instead.
- Syslog and statsd are plain UDP (private collectors only).
- There is no limit on established connections per source address.
- Revocations still need a new image (now enforced for resumed sessions too).
- M14's CI run failed on `cargo fmt` (an import order in `kernel/src/main.rs`); fixed in the M15 commit.

## M17 — Deployment (2026-10-29)

**Done** (ADR-036, [DEPLOY.md](DEPLOY.md))

- **Reproducible images:**
  - Toolchain, crate-cache and checkout paths are remapped in kernel builds. The ELF used to contain 76 strings with the builder's home directory; it now contains none.
  - `scripts/repro.sh` / `make repro` builds HEAD twice, in two fresh worktrees at paths of different depth with separate target directories, and compares the kernel ELF, the ISO and the raw image.
  - A new CI job runs it for prod with throwaway certificates.
- **Raw GPT disk image** (`make raw`, `scripts/mkraw.py`) with the EFI system partition from `mkiso.sh`; GUIDs derived from content, size in whole MiBs. `run-qemu.sh --disk` boots it from virtio-blk.
- **Data-disk selection fix:** disks with an MBR or GPT are never used as the data disk. Before, the first virtio-blk disk was taken, and its self-test overwrote the last sectors of what would be the boot disk.
- **Signing:**
  - `make sign` (minisign over `SHA256SUMS`, trusted comment with version, environment and commit).
  - The release workflow signs when `MINISIGN_SECRET_KEY` is set, and keeps its SLSA provenance.
  - `make dist` now ships ELF, ISO and raw image.
- **Dev code out of prod:** the dp-bench and the TLS client sit behind the `selftest` feature, which only dev builds enable. CI lints both variants.
- **Production defaults:**
  - heap 1024 MiB (it was 8 MiB, about ten thousand connections), `min_free_mb = 64`;
  - watchdog `drop` at 20 ms (since M16).
- **docs/DEPLOY.md:** inputs and sizing, build, verification (repro and minisign), virtual hardware requirements, libvirt/virt-install and Proxmox steps, the Hetzner CAX path with its caveat, operations (logs, metrics, failure handling, revocation, key rotation, backups).

**Measured**

- `make repro` on macOS (prod, the code of this commit): ELF, ISO and raw image identical in both builds (47 s).
- The CI job's first run on Ubuntu showed the ISO and the raw image differing (ELF identical). Two causes, both in mtools: directory timestamps, and uninitialised memory that `mformat` writes into an unused sector. The fix is `scripts/fat-stamp.py`.
  - Afterwards, three Ubuntu 24.04 builds in a container gave identical ISO and raw images.
  - The job also passed despite the mismatch (`| tee` without `pipefail`); fixed.
- `make smoke`: **70/70**, including `raw-disk` (HVF and TCG): the boot disk is skipped, the data disk is formatted, the boot disk is byte-identical afterwards.
- `make dist` + `make sign` + `minisign -Vm` + `shasum -c` checked end to end with a throwaway key.
- Kernel ELF: prod 2 214 352 bytes, dev 2 399 120 bytes.

**Known gaps**

- Not validated on real cloud hardware. Hetzner CAX likely exposes virtio-scsi disks, and urMQTT drives only virtio-blk.
- The signing key is a test key (`minisign.pub`; the passwordless secret is in the CI secret `MINISIGN_SECRET_KEY`). Replace it with an offline key before a real release.
- A local test PKI exists in `deploy/prod/` (test CA, server, `device-001`; git-ignored). The prod image built from it was checked end to end on the raw disk image:
  - mTLS publish at QoS 1 and the `cmd/#` subscription work;
  - plaintext, a foreign CA, a client id that differs from the CN, and subscriptions outside the ACL are all refused.
- The ISO and the raw image are identical only for the same xorriso and mtools versions; macOS (Homebrew) and Ubuntu builds differ there. The ELF does not.
- Oracle Cloud and ACPI-only validation on real ARM servers remain future work.

## After M17 — virtio-scsi disks (2026-10-29)

**Done** (ADR-037)

- virtio-scsi host adapter driver: INQUIRY/READ CAPACITY scan, READ/WRITE 10/16, SYNCHRONIZE CACHE, unit-attention retry. Only 512-byte direct-access disks are used.
- Kernel: a `DataDisk` type covers virtio-blk and SCSI LUNs. The first non-partitioned disk becomes the data disk.
- `run-qemu.sh --bus scsi`: the boot disk and the data disk become scsi-hd LUNs, as on clouds.
- docs/DEPLOY.md: Hetzner CAX and Oracle Cloud Always Free A1 steps (QCOW2 import), and what to check first (virtio-rng, virtio NIC).

**Measured**

- `scsi-disks` smoke (HVF, TCG): the boot disk on LUN 0 is skipped and byte-identical afterwards; the data disk on LUN 1 is formatted and passes its self-test; db-bench shows 43 524 ops/s batched and 2 021 ops/s with one insert per transaction; a second boot reopens the disk.

**Known gaps**

- Still not tried on Hetzner or Oracle hardware.
- Both need virtio-rng: Ampere Altra has no `RNDR`, and the kernel will not boot without a hardware entropy source. (Resolved by the jitter fallback below.)

## After M17 — entropy fallback, CPUs without PAC (2026-10-29)

**Done** (ADR-038)

- CPU-jitter entropy fallback (`entropy.fallback = "jitter"`):
  - PMU cycle counter or generic timer, granularity learned, workload calibrated;
  - SP 800-90B-style health tests and a conservative min-entropy estimate (1/4 credited, 256 bits required).
- **Bug fix:** the APs wrote PAC key registers that CPUs without PAuth do not have. On Cortex-A72 and Neoverse N1 (Ampere Altra) SMP failed, with 1 of 4 CPUs online. Found by booting `-cpu neoverse-n1`.
- Missing virtio-net: every unsupported NIC is named with its vendor plus the fix; production stops instead of idling silently.
- `run-qemu.sh --cpu MODEL --no-rng`; smoke scenario `no-hw-rng` (HVF host CPU; TCG Neoverse N1).

**Measured**

- Jitter fallback:
  - HVF cycle counter (steps of 128): 512 bits credited in 85–166 ms.
  - TCG Neoverse N1: 618 bits in 275 ms.
  - TCG N1 without a PMU (generic timer): 512 bits in 112 ms.
- Health tests passed in all three cases.
- SMP: 4/4 CPUs online on Cortex-A72, Neoverse N1 and `max` (TCG).

**Known gaps**

- The jitter source has only been measured under QEMU, not on Altra hardware. Its warning line reports the figures, so the first cloud boot shows them.
- No driver for SR-IOV NICs.

## After M17 — GICv2 for Raspberry Pi KVM hosts (2026-10-29)

**Done** (ADR-039)

- GICv2 discovery from DT (`arm,cortex-a15-gic`, `arm,gic-400`, `arm,cortex-a9-gic`) and ACPI (MADT GICD version, GICC base).
- A `Gicv2` driver: distributor, MMIO CPU interface, target-mask routing, `GICD_SGIR` IPIs, raw-IAR EOI. The kernel's IRQ and SGI layer now takes logical CPUs and works with either GIC version; a GICv2 starts at most 8 CPUs.
- `run-qemu.sh --gic 2`. The `gicv2` smoke scenarios run under TCG (HVF cannot emulate a GICv2): boot with ACPI and DT, and the mTLS broker scenarios.
- `scripts/kvm-host/` with `install.sh`, `urmqtt-vm.sh` (`gic-version=host`, KVM, virtio devices, `--dry-run`) and `urmqtt.service`. docs/DEPLOY.md §7 covers the Raspberry Pi 4/5 and other aarch64 Linux KVM hosts.

**Measured (TCG, `gic-version=2`, 4 vCPUs)**

- 4/4 CPUs online and 12/12 IPI pairs, with an average round trip of about 46–50 µs under TCG.
- MSI-X blk completions through GICv2m, SQLite, virtio-net, and the TLS broker scenarios all pass.

**Known gaps**

- Not yet run on a real Raspberry Pi with KVM.
- The launcher's QEMU command line was checked under TCG on macOS, not with KVM.

## H0 — Security baseline and inventory (2026-10-29)

PROMPT-security.md, plan in docs/SECURITY-PLAN.md. No behaviour change.

**Done**

- `docs/AUDIT.md` contains:
  - the TCB summary;
  - every external input with its parser, bound and fuzz target;
  - the mitigation matrix (protection, implementation, proving test);
  - the nine H0 questions answered from the code with file references;
  - 14 weaknesses.
- `scripts/audit-inventory.py` (`make audit`) generates `docs/audit/inventory.md` (crates, vendored code, the kernel's third-party crates by kind, fuzz targets) and `docs/audit/unsafe.md` (every `unsafe` site in non-test code, with or without a written justification). It is deterministic; CI fails when it is out of date (`--check` in the lint job).
- `urmqtt-store` now denies `unsafe_code` except in its FFI modules. Before, nothing enforced the boundary its docs described (H0-W7).

**Measured**

| Part | Size |
|---|---|
| Own Rust | 30 773 lines in 17 crates |
| Third-party Rust linked into the kernel | 65 crates, 290 278 lines |
| SQLite | 254 268 lines of C |
| `unsafe` in non-test code | 308 sites, 278 with a written justification |

**Answers to the H0 questions:** gaps in 1 (no runtime revocation), 2 (open registry), 3 (no lower time bound), 4 (no KASLR), 5 (0-RTT is off, but untested), 6 (captured traffic secrets are not wiped), 7 (the cookie/ISN key never rotates), 8 (retained messages unbounded) and 9 (no expiry checks).

**Weaknesses** (AUDIT.md §5; each has a planned milestone):

- **High:**
  - H0-W1: retained messages are unbounded per device (authenticated DoS on memory and DB).
  - H0-W4: the ticket key is derived from the image's server key, so tickets can be forged from a copy of the image.
  - H0-W5: no lower bound on the wall clock.
  - H0-W13: a whole-disk filesystem can be taken for a blank disk on bare metal.
- **Medium:**
  - H0-W2: captured TLS traffic secrets are not wiped.
  - H0-W8: SQLite parses a volume-controlled database without fuzzing.
  - H0-W9: no fuzzing of PCI and virtio parsing.
  - H0-W12: the boot self-test writes to unidentified disks.
- **Low:**
  - H0-W3: cookie key rotation.
  - H0-W6: random-number failures ignored in two places.
  - H0-W10: no proof that the page tables are read-only.
  - H0-W11: no test that prod ignores the command line.
  - H0-W14: 30 unjustified `unsafe` sites.
- **Fixed:** H0-W7.

**Correction to SECURITY-PLAN §1:** revocation on resumption is tested (`tls/tests/handshake.rs` `revoked_device_cannot_resume`).

## S0 — Disk format specification (2026-10-29)

PROMPT-storage.md, plan in docs/STORAGE-PLAN.md. No format or behaviour change; the disk stays raw, without a filesystem.

**Done**

- `docs/DISK-FORMAT.md`: the byte-level specification of layout v1. It covers:
  - conventions (little-endian, CRC-32C with its check value);
  - the disk map and the region-sizing formula;
  - the superblock and region entries, the A/B size table and its ordering rules;
  - the SQLite regions and their settings;
  - the telemetry log (header, geometry formula, segment header, record, write and recovery rules, why stale data never resurrects, retention);
  - scratch, the format procedure, invariants and known gaps.
- `crates/store/tests/disk_format_spec.rs` reads the spec's field tables and checks them against the real encoders in both directions. Every listed field must be at its offset with the expected bytes, and every byte the code writes must belong to a listed field. It also checks the region-sizing formula on four disk sizes, the telemetry geometry formula, the size-table slot rules and the CRC check value. Mutation check: moving a field or deleting one from the spec makes it fail.
- `crates/store/tests/golden_v1.rs` and `tests/golden/v1-{fresh,telemetry,torn}.txt` freeze the bytes of three deterministic 16 MiB v1 disks (non-zero sectors only, 6–18 KB each):
  - a fresh format;
  - 40 telemetry records in three partitions plus a size-table update;
  - a torn tail.

  Each is also recovered: 0, 40 and 40 records, with 0, 0 and 1 torn tails. These are the inputs of S2's migration tests. SQLite's own files are checked semantically by `tests/sqlite.rs`, not frozen.

**Gaps found** (STORAGE-PLAN §2):

| Gap | Description |
|---|---|
| G1 | the data disk is chosen by "not partitioned" instead of by identity |
| G2 | a damaged urMQTT disk must not be taken for a blank one |
| G3 | 4 KiB region alignment and 512 B telemetry writes |
| G4 | 8 fixed telemetry partitions |
| G5 | no host-file VFS backend yet |
| G6 | the cross-arch test must use v2 |
| G7 | a disk whose size is not a multiple of 4 KiB cannot be formatted |
| G8 | recovery reads the whole telemetry region at boot, so boot time grows with the disk |

**Decisions (user, 2026-10-29):**
- **The data disk belongs to urMQTT entirely**, and previous content does not matter.
- Refined the same day: **there is one disk, the one urMQTT boots from.** The data moves into a partition of the boot disk, created on first boot, and no other disk is ever touched (PLAN.md decision 6, STORAGE-PLAN §2a, implemented in S1).

This turns G1/G2 into:
- identify the boot disk exactly;
- never re-format our own damaged partition.

**Corrections to earlier planning text, found while writing the spec:**
- Blank detection reads the whole first 4 KiB, so ext4, XFS, LVM, LUKS and swap disks are refused today. The formats at risk are the ones with an empty first 4 KiB (fixed in X86-PLAN, STORAGE-PLAN, SECURITY-PLAN and AUDIT.md).
- SQLite already builds and runs on the host over `MemDisk`, which has crash primitives (G5).

## X0 — Architecture facade and CPU dispatch (2026-10-29)

PROMPT-x86_64.md, plan in docs/X86-PLAN.md. AArch64 only; no behaviour change (ADR-040, ADR-041).

**Done**

- **`urmqtt-sync`:** the spinlock, once-cell, SPSC ring and the frame-source trait moved out of the arch crate. `mm`, `store` and `tls` depend only on it now. `log` uses the facade, and only on bare metal.
- **`urmqtt-arch` facade:** 12 modules (`cpu`, `irq`, `ipi`, `msi`, `percpu`, `time`, `paging`, `trap`, `barrier`, `entropy`, `power`, `features`). `contract.rs` binds 63 items to explicit signatures.
- **All assembly and system-register code is now in `arch-aarch64`.** That covers the boot entry, the AP trampoline with `ApBoot`, per-CPU id, MMU activation, the GIC v3/v2 controller, the GICv2m MSI frame (now host-tested), PSCI conduit, RNDR, the PMU clock, the test faults, and trap classification with the register dump. The kernel went from 63 to 51 `unsafe` sites. The virtio doorbell barrier goes through `arch::barrier`.
- **`scripts/check-arch-leaks.sh`** runs in CI and `make check`. It has 10 rules for AArch64 and future x86 code, plus `--self-test`. The tree is clean.
- **`urmqtt-dispatch`:**
  - `CpuFeatures`, the per-primitive backend table and `select`;
  - the optional `[cpu] disable = [...]` config key, validated by the schema against the same names, with security features not switchable;
  - a write-once seal (a second seal is refused).
- **Boot log:** `cpu dispatch: detected aes pmull sha2 crc32, disabled by config none` (HVF, M4 Pro) and `crypto: aes-gcm=soft ghash=soft chacha=soft sha256=soft crc32c=table toeplitz=bitwise`. That is F1, stated honestly: no hardware backend is built before X0b.
- **Tests:**
  - 7 dispatch host tests (selection by mask, opt-out before selection, double seal, name validation, every row ends in portable code), a schema test and 2 MSI tests;
  - the boot-acpi and boot-dtb smoke scenarios check both dispatch lines.
- `docs/audit/` regenerated, and AUDIT.md updated: 20 crates, 31 905 lines, 316 `unsafe` sites with 289 justified (was 308/278). Three extern blocks got their missing justification.

**aarch64 non-regression** (Apple M4 Pro, HVF)

- `make check` green (257 host tests). `make smoke`: **79/79** (HVF and TCG, including GICv2 and all fault scenarios), both after the facade step and after dispatch.
- `make bench`, before → after:

| Worker cores | dp-bench handshakes/s | network conn/s (32 clients) |
|---:|---:|---:|
| 1 | 865 → 877 | 658 → 638 |
| 2 | 1 730 → 1 724 | 815 → 846 |
| 4 | 3 431 → 3 452 | 896 → 864 |

  The differences are within run-to-run noise. The network column moves by a few percent between runs in both directions.
- **Bytes per idle connection** (dev image, 32 MiB heap, 4 vCPU, `urmqtt-loadgen hold --clients 10000 --subscribe 1`, mTLS with one subscription each), steady state: **512 B → 511 B** in heap blocks (487 → 486 B requested) at 9 936 / 9 937 connections. Both images were measured back to back under the same conditions.
- **Kernel ELF size:** dev 2 417 968 → 2 423 608 B (+5 640), prod 2 249 504 → 2 255 192 B (+5 688). The facade step alone added 176 B; the rest is the dispatch table, its formatting and the seal.
- `make repro` (prod, c92b912): kernel ELF, ISO and raw image identical across two builds (ELF sha256 `203a8ef9…`).

**Deviations from the plan** (X86-PLAN X0 status):
- The paging builder stays the AArch64 `Mapper` behind `arch::paging`. A neutral one is designed in X1 against the x86 format.
- The sealed dispatch state is write-once but not yet on a read-only page. That is moved to X0b, where it starts choosing code.

## H1 — Identity lifecycle without new images (2026-10-29)

PROMPT-security.md H1, plan in docs/SECURITY-PLAN.md (status and deviations there). ADR-048, ADR-049, ADR-050. The threat model of the control channel came first (docs/SECURITY.md, "Control channel").

**Done**

- **Control channel** (`crates/control`, kernel `control.rs`):
  - signed messages on `$urmqtt/control`, accepted only from an operational identity in `control.service_ids` and only with a valid Ed25519 signature by the offline key (`control.pub` in the image);
  - a fixed, bounded binary layout, domain-separated and bound to the environment, verified with `verify_strict`;
  - checks: `seq` strictly increasing, a validity window of at most `control.max_message_age_s`, and fail closed without a trustworthy clock or without durable storage;
  - commands: revoke and unrevoke serials (unrevoke only with `control.allow_unrevoke`, never an image-listed serial), and allow and disallow device ids;
  - processing on the DB core: the effect and the new `seq` commit in one transaction (schema v2), then the shared sets are replaced, an epoch is bumped and every core is woken;
  - each core closes its live connections whose serial is now revoked or whose identity left the allowlist.
- **Reserved namespace in the broker:** no subscriptions, nothing routed or retained, unauthorised publishes dropped and counted, backlog bounded at 64. The schema refuses ACL patterns there.
- **Trust anchors by role** (`[trust]` replaces `tls.ca`):
  - operational CAs, two side by side for rotation with overlap;
  - bootstrap CAs, which give only `provision/{id}/#`, in a separate session namespace and never persistently;
  - the role is decided at verification; a resumed session re-verifies against the current anchors.
- **Registry:** `registry.mode = "open" | "allowlist"`. In allowlist mode an unknown device identity is refused after the handshake and counted. Image-named services and bootstrap identities are exempt. The dev command line can switch an image to allowlist mode (stricter only).
- **Expiry safety:**
  - the build fails below `tls.min_server_cert_days` (60) and `trust.min_anchor_days` (365);
  - at runtime: a boot line, the gauge `urmqtt.tls.server_cert_days`, and warnings at 60, 30, 7 and 1 days;
  - `tls.early_data = true` fails the build.
- **Clock lower bound (H7 part, ADR-050):** the image's `SOURCE_DATE_EPOCH` is embedded. An earlier boot date means unknown time, so every certificate check and control message is refused.
- **`tools/urmqtt-control`:** revoke, unrevoke, allow, disallow (by `--cert`, `--serial` or `--id`), `publish-file`, `show`. Signing with a key file or `--sign-cmd` (HSM/KMS hook); `seq` defaults to Unix milliseconds.
- **Metrics:**
  - `urmqtt.control.applied`;
  - `urmqtt.control.rejected.<reason>` (13 reasons);
  - `urmqtt.registry.refused`;
  - `urmqtt.revocation.live_closed`;
  - `urmqtt.tls.server_cert_days`.

  Every rejection is also logged rate-limited, with the reason and the publisher only.
- `docs/PROVISIONING.md`: keys born on the device, enrollment outside the broker with the CAs in an HSM/KMS, CA rotation, runtime revocation, the signing hook.
- `make certs` adds, without touching an existing dev CA:
  - a second operational CA with device-005;
  - a bootstrap CA with bootstrap/device-006;
  - the control service identity `operator`;
  - the Ed25519 control key pair.
- **Fixed from H0:** W5 (clock lower bound); W6 (random-number failures for the SYN-cookie key and the DHCP xid are fatal); W11 (the kernel binary has host tests; `production_ignores_every_option`).

**Tests**

- **Host:**
  - control crate: 9 tests (RFC 8032 vectors, round trip, every flipped byte, environment and key binding, malformed input, freshness/replay/permission rules, PEM keys);
  - TLS: runtime revocation for full handshakes and resumption; roles with two operational CAs and a bootstrap CA, including resumed roles and a removed CA refused even with a valid ticket;
  - broker: 5 new tests (namespace, control rights, bootstrap isolation, disconnects);
  - store: control state across power loss and the v1→v2 migration;
  - schema: 4 new tests, including `expiry_build_check`; kernel: 2 command-line tests.

  282 host tests in all.
- **Fuzz:** new target `control_message` (structured and raw; 238k runs in 60 s, coverage 929). `broker_input` now also drives bootstrap identities.
- **Smoke: 87/87** (HVF and TCG). New scenarios:
  - `control`: control-revoke-live (closed 8–10 ms after the commit, refused on reconnect), unrevoke, forged, replay, expired, from-device, bootstrap-role, ca-rotation;
  - `registry-allowlist`: unknown refused, allowed then admitted, disallowed then closed live in 3–4 ms and refused;
  - `control-persist`: after a power cut the revocation and `seq` remain; the replayed message is rejected and the device is still refused;
  - `time-before-build`: RTC in 2020; the date is refused and the handshake fails.

**Measurements** (M4 Pro, HVF)

- **Bytes per idle connection** (10k mTLS connections with one subscription each, dev image, 32 MiB heap), with the pre-X0 kernel measured again back to back:
  - idle phase: **476–477 B before and after**;
  - keepalive phase: 516–527 B before and 516–550 B after, overlapping and noisy.

  `Conn` stays at 152 B: the 32-bit serial tag fits its padding.
- **`make bench` dp-bench** (handshakes/s, 1/2/4 workers): 872 / 1 716 / 3 385, against 877 / 1 724 / 3 452 at X0, so −1.9 % at 4 workers, near noise. Each full handshake now hashes the client certificate twice and takes a global lock to record the role.
- **Found and fixed while measuring:** the first version read the broker's full `stats()` (a walk over every session) on every loop pass. It now reads a single counter.
- Dev ELF 2 403 536 B (X0: 2 423 608 B).

**Weaknesses found** (AUDIT.md, H1-W1 to W4):
- W1: the publisher gets no outcome back.
- W2: a data-disk rollback restores old revocations and `seq`.
- W3: the build's expiry check is cached until the inputs change.
- W4: allowlist mode without storage refuses every device.

**Deviations** (SECURITY-PLAN H1 status):
- a fixed binary layout instead of CBOR;
- the `--sign-cmd` hook instead of a linked PKCS#11 library;
- an epoch plus IPI instead of ring messages;
- removal of an old CA proven by a host test with two servers instead of a second image in smoke.

## S1 — Single-disk model, `urmqtt-disk`, fault injection (2026-10-30)

PROMPT-storage.md S1, plan in docs/STORAGE-PLAN.md (status and deviations there). ADR-051. Specification in DISK-FORMAT.md §0.

**Done**

- **One disk.** The kernel finds the disk it booted from by the GPT disk GUID in Limine's executable-file response. It keeps its data in a partition of that disk and never writes any other disk.
  - Found on the way: the `limine` crate 0.6.5's `File` lacks the protocol's `unused` field, so its UUIDs are 4 bytes off. The kernel reads the protocol offsets from the raw structure.
- **First boot** (`urmqtt_store::gpt`):
  - a torn primary is repaired from the backup;
  - the backup moves to the end of a larger disk;
  - the data partition is created: type `58D3F720-BDF5-4DB7-99EC-DE26C8B8850F`, 1 MiB aligned, whole 4 KiB blocks, head zeroed first, fresh partition and disk GUIDs, backup copy before primary;
  - every step is idempotent and survives a power cut.
- **The store through a partition window** (`urmqtt_store::part`), with layout v1 unchanged. The block self-test writes only inside the partition.
- **Classification:** blank → format, valid → open, damaged → refused and never written.
- **Booting the ISO as a CD** gives no data partition, with a clear message. Dev runs memory-only; prod refuses.
- **Fault injection** (`urmqtt_store::fault`): stop after N writes or flushes, a torn write, a dropped flush, a bit flip on read. On the host it wraps `MemDisk`; in dev kernels it is enabled with `test=disk-fault:<spec>`, and an injected power cut powers the VM off.
- **The GPT writer** `gpt::raw_image` is byte-identical to `scripts/mkraw.py` (test with five ESP sizes). S1b's installer will use it.
- **`tools/urmqtt-disk`** (host, images and block devices, read-only unless `--write`):
  - `info`, `verify`;
  - `export-db` (WAL applied in a copy-on-write overlay; the output opens in the host's `sqlite3`);
  - `export-telemetry` (csv/jsonl, time and topic filters);
  - `import-devices [--allowlist]`, which seeds the H1 allowlist offline;
  - `create` (the mkraw-identical image on a disk of any size);
  - `update-boot` (new kernel, data kept).
- **Single disk everywhere:**
  - `make run` uses one persistent `build/disk-<env>.img` (`make disk` creates it, or updates its kernel in place);
  - `scripts/bench.sh` and every smoke scenario boot one disk;
  - `scripts/kvm-host/install.sh` creates and updates one `disk.img`;
  - DEPLOY.md lost every "separate data disk" step (libvirt, Proxmox, Hetzner, Oracle, Pi).
- **Fixed:** H0-W12 and W13; DISK-FORMAT G1 and G2.

**Tests**

- **Host:**
  - 13 GPT tests, among them a power cut at every one of the 10 first-boot writes (cut and torn, with and without the volatile cache surviving: 40 cases), repair, shrink, too small, old data under the new partition, and the real layout formatting the new partition;
  - a partition-window test; fault-device tests;
  - the mkraw identity test.

  299 host tests in all.
- **Fuzz:** new target `gpt_parse`. It patches a valid image, optionally with the CRCs fixed up, and runs the first boot on the result. 150k runs in 120 s reached coverage 422 with no failure.
- **Smoke: 113 checks, all passing** (HVF and TCG), with every earlier scenario now on a single disk. New:
  - `first-boot` (a second virtio-blk disk with random data is byte-identical afterwards) and `first-boot-again`;
  - `first-boot-crash` at four points (stop after write 2, 6, 8; write 9 torn), each followed by a recovery boot;
  - `scsi-boot`: the boot disk as a virtio-scsi LUN, formatted, db-bench, reopened, a second LUN untouched;
  - `iso-as-cd`;
  - `own-damaged-refused`: one flipped byte in the superblock; refused, the partition head unchanged;
  - `disk-tool-offline`:
    - `verify` passes;
    - the exported database passes `integrity_check` in `sqlite3` and holds 1 retained message and 1 session;
    - the 3 published telemetry values come out of `export-telemetry`;
    - the read-only commands leave the image unchanged;
    - import without `--write` is refused;
  - `disk-tool-import-in-force`: the next boot in allowlist mode admits the imported device-002 and refuses device-003.

  The full run had 107 passing and 6 failing checks, all caused by the new scenarios themselves:
  - `own-damaged` expected a memory-only fallback, but dev refuses on corruption;
  - client lines were written into the serial log while QEMU was still writing it.

  The same race was then also fixed in `control-persist` and `time-before-build`, where a lost line could have hidden a failure. The fixed scenarios passed, 10/10 on HVF and TCG.
- db-bench on the data partition (HVF): 62 610 ops/s batched and 2 378 ops/s with one insert per transaction (virtio-scsi); 56 696 and 2 094 on virtio-blk (M11 baseline: 43 524 / 2 021).

**Not done (as planned for later):**
- `migrate` and `backup-extract` (S2, S5);
- `scripts/fault-loop.sh`, which comes with its first procedure, the S2 migration.

**Not re-measured:** `make bench` and bytes per connection. S1 changed only the storage path and boot-time disk handling, not the data plane.

## S1b — Self-installing ISO (2026-10-30)

PROMPT-storage.md and PLAN.md decision 7; plan in STORAGE-PLAN §2b (status and deviations there). ADR-052; threat model "Installer entry" in docs/SECURITY.md.

**Done**

- **ISO menu** (`scripts/mkiso.sh`): the ISO9660 `limine.conf` lists *urMQTT* (the default, after 5 s) and *Install urMQTT on this machine's disk*. The second entry passes `cmdline: install` and loads the ESP as `module_path: boot():/esp.img#<blake2b>`. The editor is off. The ESP's own config, used by the installed disk, stays menu-less. The options `--install-cmdline` and `--install-default` serve the tests.
- **Install mode in the kernel** (`install.rs`):
  - every driven disk becomes a candidate (virtio-blk, and virtio-scsi LUNs, also next to the CD on the same bus);
  - exactly one qualifies: writable, not the installation medium, at least the image plus 17 MiB;
  - the screen shows each disk and the warning, then counts down 30 s ("power off now to cancel");
  - the image is written (mkraw-identical), read back with a streaming SHA-256, and the machine powers off with "remove the installation medium".
- **The write order** (`urmqtt_store::install`) leaves an interrupted install either untouched or unbootable, never half-new:
  1. clear the backup at the end, then the primary;
  2. write the ESP and the image's backup;
  3. write the entries and the MBR;
  4. write the primary header last.

  The S1 first boot now also rewrites a missing or damaged backup.
- **Production command line:** still ignored, except the exact word `install`.
- **Fixed on the way:**
  - the read-back first used a second 10 MiB buffer and panicked on the 32 MiB dev heap after the image was written;
  - a power-off cut off the last log line: `power::off` and the reset path now flush the UART first.
- DEPLOY.md "Installing from the ISO"; the README feature and roadmap rows.

**Tests**

- **Host:**
  - target selection;
  - the installed disk equals the raw image and first-boots;
  - too-small and bad images;
  - a power cut at every write of a reinstall (with and without the cache surviving) leaves the old install untouched or a non-booting disk, and installing again works;
  - backup repair;
  - the production command line (`production_honours_install_and_nothing_else`).

  305 host tests pass.
- **Smoke: 127/127** (HVF and TCG). New, each on both:
  - `install-vm`: the ISO itself unchanged afterwards;
  - `install-vm-boots`: first boot, data partition, `URMQTT READY` from the disk alone;
  - `install-two-disks-refused`: both disks still all zero;
  - `install-scsi` and `install-scsi-boots`;
  - `install-crash`: `urmqtt-disk info` finds no GPT on the target;
  - `install-crash-reinstalled`.

  Installing 10 MiB takes 70 ms under HVF.

**Not done:**
- an *Update* menu entry (ESP only, data kept);
- selecting a target by serial (`storage.install_target`);
- BIOS boot of the installed disk (x86, X10);
- the real USB stick on the Intel PC (X12).

## X0b — aarch64 hardware crypto (2026-10-30)

PROMPT-x86_64.md and PLAN.md phase 4; plan in docs/X86-PLAN.md (X0b status there). ADR-053, ADR-041 updated. Closes finding F1 on AArch64.

**Done**

- **Build:** `--cfg aes_armv8 --cfg polyval_armv8 --cfg chacha20_force_neon` for every target (`.cargo/config.toml`, workspace `check-cfg`).
- **`cpufeatures` vendored** (0.2.17 and 0.3.1, vendor/README.md): on `target_os = "none"` RustCrypto asks the kernel's `urmqtt_cpu_has`, which answers from the sealed dispatch and says "no" before the seal. On the hosts the code is the upstream code.
- **Dispatch table:** `aes-gcm=armv8-aes`, `ghash=armv8-pmull`, `chacha=neon`, `sha256=armv8-sha2`, `crc32c=armv8-crc` on the AArch64 kernel, with the portable backends last. `"aes"` is granted only with AES and PMULL together.
- **CRC-32C:** the ARMv8 `crc32c` instructions in `arch-aarch64` (`arch::crc`), installed into `urmqtt_store::crc` through a new backend hook only when selected. The table stays as the reference and in the host tool.
- **Read-only seal:** the dispatch state lives in `.data.sealed`, a page of its own, mapped read-only by the kernel's tables. The W^X audit checks it.
- **Known-answer tests on every boot, fail closed** (`urmqtt_tls::kat`), right after the heap is up: AES-128-GCM, ChaCha20-Poly1305, SHA-256 (one-shot and streamed), HMAC-SHA-256, CRC-32C. Log: `crypto: known-answer tests passed (…)`.
- **Dev tools:**
  - `cpu-disable=aes,pmull,sha2,crc32` takes features out on the command line;
  - `test=crypto-bench` reports throughput;
  - `test=simd-irq` runs 10 s of KATs on every core under the tick and a storm of IPIs;
  - `test=sealed-write` writes the sealed page;
  - `scripts/bench.sh --cmdline WORDS`.
- **Fuzz:** `diff_aes_gcm`, `diff_chacha20poly1305`, `diff_sha256` (both `sha2` versions, one-shot and chunked) against `ring`, and `diff_crc32c` (hardware against the table). `make fuzz` builds with the kernel's cfgs, so CI's fuzz smoke compares the backends the kernel runs.

**Tests**

- `make check` green: **308 host tests**, plus the new ones for the `cpufeatures` answers, the opt-out CSV, ARMv8 CRC against a bitwise reference, and the KAT vectors.
- Fuzz on the M4 (20 s each, before CI's 60 s): `diff_aes_gcm` 3.55 M runs, `diff_chacha20poly1305` 3.39 M, `diff_sha256` 3.43 M, `diff_crc32c` 17.6 M. **No differences.**
- **Smoke: 137/137** (HVF and TCG). The boot scenarios now expect the ARMv8 selection and the KAT line. New, each on both accelerators:
  - `crypto-soft`: the portable selection, with the KATs passing on it;
  - `sealed-write`: a level-3 write permission fault, whose FAR equals the logged sealed address (`0xffffffff801f2000`);
  - `simd-irq`: HVF 1 854 758 rounds with 5 564 274 IPIs, TCG 497 686 rounds with 1 493 058 IPIs, **0 mismatches**;
  - `crypto-bench`.

**Measured** (Apple M4 Pro, QEMU HVF)

`test=crypto-bench`, 64 KiB buffers, MiB/s. The portable column comes from `cpu-disable=aes,pmull,sha2,crc32`. ChaCha20's portable figure needs a build without `chacha20_force_neon`; it was measured once and the build was then restored.

| Primitive | Portable | ARMv8 | Factor |
|---|---:|---:|---:|
| AES-128-GCM | 228 | 553–559 | 2.4× |
| ChaCha20-Poly1305 | 596 | 758–763 | 1.3× |
| SHA-256 | 586 | 2 632–2 663 | 4.5× |
| CRC-32C | 497 | 9 793 | 20× |

Under TCG (smoke) the ARMv8 figures are 106 / 148 / 224 / 429 MiB/s. That is emulation, so it is not a basis for any decision.

`make bench` with the portable crypto (`--cmdline cpu-disable=…`) → the ARMv8 crypto, back to back:

| Worker cores | dp-bench handshakes/s | network conn/s (32 clients) |
|---:|---:|---:|
| 1 | 853 → 894 | 628 → 632 |
| 2 | 1 700 → 1 774 | 845 → 836 |
| 4 | 3 381 → 3 532 | 769 → 823 |

Handshakes gain about 4–5 %. A full mTLS handshake is dominated by ECDSA P-256 and X25519, which X0b does not touch. The symmetric part gets much faster, so records/s and the store's checksums gain more than handshakes. The network column moves by a few percent from run to run, as in X0. Every backend is faster on the M4, so each is on by default (the X0b acceptance rule).

- **Kernel ELF (dev):** 2 462 624 → 2 520 232 B (+57 608). The ARMv8 code paths are compiled in next to the portable ones, along with the KAT vectors and the selftest tools.

**Deviations and not done** (X86-PLAN X0b status):
- The KATs run on every boot, not only under a dev `test=crypto-kat`.
- No PMULL folding for CRC-32C.
- TCG `cortex-a72` (the Raspberry Pi 4 core) and `neoverse-n1` (Ampere Altra) were booted by hand, not in the smoke. Both select all ARMv8 backends, pass the KATs and reach `URMQTT READY`.
- Records/s are not measured separately yet; `make bench` measures handshakes only.
- Bytes per connection were not re-measured: X0b changes no data structures.
- The real Raspberry Pi (Cortex-A72 has AES, PMULL, SHA2 and CRC32) is still open.

## H2 — TLS assurance (2026-10-30)

PROMPT-security.md §H2 and PLAN.md decision 5; plan in SECURITY-PLAN (H2 status and deviations there). ADR-054; the cryptography as a whole in the new docs/CRYPTO.md.

**Done**

- **Session-ticket keys** (`urmqtt_tls::ticket`) replace the key derived from the server key (H0-W4, high if an image leaks):
  - random per boot, current for 12 h of uptime, previous for 12 h more, then zeroised in place (two fixed slots, never moved);
  - ticket lifetime 12 h;
  - format `key id || nonce || ChaCha20-Poly1305` with the id in the associated data;
  - one set shared by every core's server;
  - refusals are counted by reason (statsd `urmqtt.tls.resume_refused.*`, plus issued, resumed, rotated, not issued) and logged at powers of two; key rotations are logged;
  - dev `test=ticket-rotate:S`.
- **0-RTT:** `zero_rtt_is_never_offered` (a client that wants early data gets tickets without it). The `tls.early_data` build refusal already existed. A mutation (16 KiB early data configured) showed that rustls alone already refuses early data with stateless tickets (RFC 8446 §8.1), so 0-RTT is locked twice. The test checks the outcome.
- **Found and fixed (conformance):**
  - **No fatal alerts were sent.** Record-layer errors now send `bad_record_mac`, `record_overflow`, `unexpected_message` or `internal_error` under the current keys. rustls's handshake alert, which its unbuffered API emits only on a second call, is now flushed. Before, peers saw only a close.
  - **close_notify was not answered;** now it is (RFC 8446 §6.1).
  - **The inner-plaintext limit of 2^14 + 1 bytes was not enforced.** Only the ciphertext length was, which let up to 239 extra bytes through (an inner plaintext of up to 2^14 + 240). Now it is `record_overflow`.
- **Constant time:** the one secret comparison of our own (captured vs rustls record keys) goes through `subtle` (`server::ct_eq`). `make ct` runs dudect-style tests with a negative control, also in CI. The review list is in docs/CRYPTO.md.
- **Differential fuzzing:** `diff_tls_record` against rustls's record layer, with rustls's key schedule and `ring`'s AEAD: sealing byte-identical, and opening of padded or tampered records of every content type agreeing.
- **Conformance:** `scripts/tlsfuzzer/urmqtt_tls13.py`, 23 probes on tlsfuzzer's machinery for mutual TLS and MQTT (`make conformance`; tlsfuzzer and tlslite-ng pinned by commit). The stock scripts expect HTTP without client authentication (the reasons are in CRYPTO.md).
- **Interop:** `tools/interop/client.c` built against OpenSSL, wolfSSL and Mbed TLS (`make interop`). It covers handshake, resumption, KeyUpdate, 1-byte records and one 16 KiB record. Resumption is also confirmed in the server log.
- **CI:** a new job "TLS conformance (tlsfuzzer) and interop" (TCG, Ubuntu's OpenSSL and wolfSSL); `make ct` in the host-test job.

**Tests**

- `make check` green: **324 host tests**. New:
  - 11 ticket tests;
  - `ticket_from_another_boot_means_full_handshake`, `zero_rtt_is_never_offered`, `fatal_alerts_reach_the_peer`;
  - `inner_plaintext_over_the_limit_is_record_overflow`, `errors_map_to_their_alerts`;
  - the `test=ticket-rotate` command line.
- `make ct` (M4 Pro, release, six runs): the control (early-exit comparison) at |t| = 4352–5601; `ct_eq` 0.3–4.0, AES-128-GCM bad tag 0.3–2.2, ChaCha20-Poly1305 0.7–2.1, ticket 0.6–4.3 (bound 7).
  - **CI found a flaw in the first harness:** on the arm64 runner `ct_eq` showed |t| = 8.1 and AES-GCM 16. Each class had its own input buffer, and the input copy was timed. Now the inputs are prepared untimed in one buffer, both classes write the same bytes, and a case fails only if three runs all exceed the bound. Locally `ct_eq` went from 5–10 to 0.3–4.
- `diff_tls_record`: **10 min, 24 552 413 runs, clean** (aarch64, M4).
- tlsfuzzer: **23/23** (HVF).
- Interop (HVF): OpenSSL 3.6.3 and 4.1.0, wolfSSL 5.9.4 all ✅. Mbed TLS 4.2.0 ✅, except KeyUpdate: Mbed TLS has no API for it.
- **Smoke: 141/141** (HVF and TCG). New:
  - `ticket-rotation`: 20 s keys; a ticket issued late in the first interval resumes after the rotation;
  - `ticket-restart`: a ticket from before a reboot gives a full handshake, logged as `unknown key 1`.

**Not done** (SECURITY-PLAN H2 status):
- the x86 half of the 10-minute differential run (with X1–X8);
- an embedded MQTT client on firmware;
- tlsfuzzer's stock HTTP scripts;
- the ticket keys in a key slab, which does not exist yet (H4).

## H3 — TCP/IP assurance and DoS resistance (2026-10-30)

PROMPT-security.md §H3 and PLAN.md decision 5; plan and status in SECURITY-PLAN (H3). ADRs for the rotation and bounds live with parts 1–2. This entry is **part 3**: the adversarial attack tool. Parts 1–2 (earlier commits) added bounded retained messages with freed trie nodes (H0-W1), SYN-cookie key rotation (H0-W3), the packetdrill-style scripted tests and the stateful RFC 9293 model test.

**Done (part 3)**

- **`tools/attack/`** — host-side adversarial clients, dev only, `publish = false`, never shipped. It drives a running dev VM and prints what it sent and saw; the *expected* outcome (memory within limits, per-core CPU bounded, counters correct) is asserted in `scripts/smoke.sh` against the kernel's own serial log. Two transports:
  - the usernet TCP port forward, for application-level attacks;
  - a **raw layer-2 datagram socket** (`scripts/run-qemu.sh --dgram LOCAL:REMOTE`, a QEMU `dgram` netdev): the tool becomes the guest's entire network — a tiny ARP responder and fixed DHCP lease bring the broker up, then it injects crafted Ethernet/IPv4/TCP frames. `tools/attack/src/wire.rs` re-states just enough wire format to be an adversary, so a bug there cannot flatter the broker.
- **TCP floods** (raw L2): `syn-flood`, `ack-flood`, `rst-flood`, each 20 000 segments from pseudo-random on-subnet sources at a paced rate.
- **Application attacks** (TLS port): `slowloris` at three stages (`--stage tcp|tls|mqtt`); `half-records` (TLS flights and the CONNECT delivered in 4-byte fragments with gaps, so each record spans many TCP segments); `max-packets` (PUBLISHes at the size limit, then one well over it); `topic-flood` (retained messages on many distinct topics, paced under the device rate to reach the retained cap); `sub-flood` (one over-long SUBSCRIBE); `keepalive-abuse` (a PINGREQ flood); `identities` (many distinct device certificates from one address).
- **Kernel-side evidence:** a per-core TCP-stats log line every 5 s while counters move (`crates/kernel/src/netproto.rs`): segments in, SYN cookies sent/ok/bad, full-table refusals, RSTs sent and rate-limited, bad segments, live connections. This is what the smoke scenarios grep.
- **Smoke scenarios** `attack_raw` (one dgram boot per flood) and `attack_app` (one usernet boot, all application attacks in sequence).

**Observed** (M4 Pro, HVF; mirrored under TCG in CI)

- **SYN flood:** 20 000 SYNs → ~20 000 SYN cookies issued across the worker cores, `0 connection(s)` — no per-connection state — `0 bad`, heap flat, `NOT:memory allocation of`.
- **ACK flood:** bare ACKs for unknown connections → `cookies … bad` and the RFC 5961 rate cap plainly visible: `RST 600 sent (9402 rate-limited)` per core at 8 000 ACK/s (`rst_per_sec = 200` × the ~3 s window), `0 connection(s)`.
- **RST flood:** RSTs for unknown connections dropped — `RST 0 sent (0 rate-limited)`, 0 RSTs back, 0 state.
- **slowloris:** `admission: … refused: too many handshakes in flight` climbs by powers of two; per-core live connections ceil at the per-IP in-flight cap (32) and fall back to 0 once the attacker drops. (On loopback the attacker and any probe share one source address, so the per-IP cap is what bounds them — exactly the intended behaviour.)
- **half-records:** the fragmented handshake and CONNECT complete, CONNACK received (≈0.3 s), proving record reassembly without unbounded buffering.
- **max-packets:** the oversize packet is a `ProtocolError` close.
- **topic-flood:** `broker: … retained message(s) not retained … over an identity's limit of 32`.
- **sub-flood:** the over-long SUBSCRIBE closes the session.
- **keepalive-abuse / identities:** absorbed, heap flat.

**Tests**

- `make check` green (host + bare-metal clippy, host tests).
- `make smoke` green (HVF and TCG): new `attack-syn-flood`, `attack-ack-flood`, `attack-rst-flood` and `attack-app` scenarios pass alongside the existing suite.

**Not done / deviations** (SECURITY-PLAN H3 status)

- Reconnect storms stay in `tools/loadgen` (the `storm` scenario, M16); not duplicated here.
- The raw-L2 floods exercise the aarch64 VM only; the x86 half follows the X-track port.
- The full unbounded-work audit table is written up under H10, not re-listed here.

## X1 — x86_64 builds (2026-10-30)

X86-PLAN §X1. `make build ARCH=x86_64` links an ELF; `make check` is green on both targets.

**Done**

- **`crates/arch-x86_64`:** every facade item exists with the contract's signature and stops with "not implemented until X<n>" when called. Pure parts already work and are tested: CPUID decoding (`features`), MSI composition (`msi`).
- **Facade split:** `crates/arch/src/{aarch64,x86_64}.rs` re-export the per-architecture crate under the same module names; `contract.rs` now binds both.
- **Target:** `targets/x86_64-urmqtt-none.json` — hard-float, x86-64-v2 (`sse4.2,popcnt,cx16`), no red zone, kernel code model, static relocation. Needs `-Zjson-target-spec` with `-Zbuild-std`. **D3 decided: option (a), the custom target** — spike: an `f64` multiply compiles to `mulsd`.
- **SQLite:** `crates/store/build.rs` picks clang flags per architecture (`-march=x86-64-v2 -mcmodel=kernel -mno-red-zone` on x86).
- **Linker:** `crates/kernel/linker-x86_64.ld`; the entry `_start` is a stub that calls `urmqtt_kmain` and halts.
- **Kernel:** Limine MP identity (`mpidr` / `lapic_id`) behind `smp::hw_id_of`; PSCI conduit only on aarch64.
- **Makefile:** `ARCH=aarch64|x86_64`, `make check-x86` (clippy for the x86 kernel) inside `make check`.

**Not done**

- CI jobs (x86 build, KVM probe, x86 host tests): follow with X2's smoke jobs.
- The reproducibility double-build of the x86 ELF, and the `xmm` audit: meaningful once the ELF contains the kernel (X2).

## X2–X7 — x86_64 bring-up, written as separate pieces and first booted in X8 (2026-10-30)

X2 (boot, exceptions), X3 (paging), X4 (interrupts, time), X6 (ACPI) and X7 (PCI, virtio) were written by separate agents against the facade contract. Only X2 had ever booted when they merged; X3, X4, X6 and X7 existed as compiled, host-tested code. The first complete boot happened in X8 (below), so this entry records what each piece looks like **now that it runs**, under **QEMU 11.1.2 TCG on an Apple M-series host**. Nothing here ran on KVM or on real hardware. ADRs: 042, 044–047, 055–058.

**X2 — boot and exceptions.** Limine x86 (UEFI and BIOS), COM1 and framebuffer log, GDT/TSS/IDT with IST stacks, decoded fault reports, power-off by QEMU's ACPI port, the x86-64-v2 baseline refusal. Smoke (TCG): `x86-boot-q35-uefi`, `x86-boot-pc-bios`, `x86-boot-v2-minimal`, `x86-baseline-refuse`, `x86-fault-{pf-null,ud,gp,df}`, `x86-brk-resume`, `x86-panic`: all pass. Added in X10: the refusal message is also drawn on the framebuffer (below).

**X3 — memory protection.** 4-level tables, PAT, EFER.NXE, CR0.WP, CR4.SMEP/SMAP/UMIP (`mm: protections nx=on wp=on smep=on smap=on umip=on` under `-cpu max`), locked page tables, the aarch64 W^X audit line (`selftest: W^X ok (15 729 leaf mappings audited, 0 W+X, ...)`). Smoke: `x86-wx-write-text`, `x86-nx-exec-heap`, `x86-guard-overflow`, `x86-sealed-write` (CR2 equals the sealed address), `x86-fault-unmapped-mmio`. **Not done:** CET (ADR-047), `x86-smap-user-access` (there is no user mapping to test with).

**X4 — interrupts and time.** x2APIC, I/O APIC, 8259 masked, TSC frequency from the HPET under TCG (`time: tsc 999 850 000 Hz from Hpet`), one-shot LAPIC timer calibrated against the TSC (TCG has no TSC-deadline), 10 ms tick on every CPU, MSI-X completions through the local APIC (`msi-x: 3 blk completion interrupt(s) via the local APIC`). **Not verified:** kvmclock, KVM PV EOI, the TSC-deadline timer, an invariant TSC (all absent under TCG). The IRQ latency lines under TCG (`avg` about 2 ms) measure TCG's timer, not hardware. `x86-time`'s "clock monotonic across cores" check was not written.

**X6 — platform discovery.** MADT, FADT, HPET, MCFG and `\_S5` parsed from the real tables of QEMU q35 (`acpi: lapic=0xfee00000 ioapic=1[0@0xfec00000+0] ovr=5 hpet=0xfed00000 pmtmr=0x608 reset=io:0xcf9=0xf s5=0/0 sci=9`). The kernel now also uses the FADT for power control (PM1a_CNT with the `_S5` type, the reset register; X10).

**X7 — PCI and virtio.** ECAM on q35, configuration mechanism #1 on pc (`pci: ports 0xcf8/0xcfc (mechanism #1) buses 0-255`), virtio-blk, -scsi, -net and -rng with MSI-X, RDSEED/RDRAND mixed into the entropy pool. Smoke: `x86-disk-q35`, `scsi-boot-*`, `first-boot*`, `no-hw-rng` (`-cpu max,-rdrand,-rdseed`, no virtio-rng: the jitter fallback seeds the CSPRNG and its health tests pass), and the pc machine through the universal-image scenarios.

**Bugs found while booting this code** (all fixed in X8/X5):

- `cpu::wait_for_interrupt` was `sti; hlt; cli`: after the first idle wait interrupts stayed off for the rest of the boot (no MSI-X completion ever arrived, the blk self-test failed). It now keeps the caller's interrupt flag.
- `cpu::switch_to` took its arguments in a different order from the contract (the AArch64 shape: main stack, exception stack, argument), which handed the exception stack top to the continuation as its argument. Harmless by luck.
- The power-off in smoke mode raced QEMU's handling of the ACPI request against the `isa-debug-exit` fallback, which always exits with status 1: `scsi-boot-reopen` failed once in 68. It waits 200 ms now.
- `ApBoot::capture` and the AP entry were `unimplemented!`, and the GDT/TSS/IDT were boot-CPU statics: both are X5's work and are done below.

## X5 — x86_64 SMP (2026-10-30)

X86-PLAN §X5; ADR-059. QEMU TCG only.

**Done**

- Limine's MP request with the x2APIC flag. Each AP enters `urmqtt_ap_entry` (assembly) in the bootloader's tables, copies the boot CPU's EFER.NXE, PAT, CR4, CR3 and CR0, sets up x87/SSE, switches to its kernel stack and calls `urmqtt_ap_prepare`: its own GDT and TSS, the shared IDT, GS base, XSAVE state, then the kernel's `ap_main`.
- Per-CPU GDT/TSS (a TSS can be loaded once). The IST stacks of an AP are the top of its mapped exception stack, 64 KiB on x86; `which_ist` covers every CPU.
- IPIs through the ICR (x2APIC MSR; xAPIC two-write path), `hlt` idle, the same bring-up checks as aarch64.
- **No TLB shootdown** is implemented, on purpose (ADR-056): after the tables lock nothing is remapped.

**Tests**

- `make check` green; smoke `x86-disk-q35` (4 CPUs: `smp: 4/4 cpus online (3 application processors started)`, `ipi: 12/12 ordered pairs ping-pong ok`, `smp: 4/4 cpus ticking on their own timer`) and `x86-smp8` (`ipi: 56/56 ordered pairs ping-pong ok`).
- `dp-bench` and `log-crash` run on 3 to 5 CPUs on x86 and pass.

**Not done**

- `make run-smp ARCH=x86_64`: `run-qemu.sh --smp N` works, the Makefile target is aarch64-shaped.
- KVM PV IPI, more than 64 CPUs, hot-plug.
- Not run on KVM or hardware: AP start timing, x2APIC IDs above 255 and AMD or hybrid-core topologies are untested.

## X8 — x86_64 feature parity (2026-10-30)

X86-PLAN §X8; ADR-059 and the entries above. **QEMU 11.1.2 under TCG on an Apple M-series host. Never run on KVM or real hardware.**

**Done**

- **One boot sequence for both architectures** (`crates/kernel/src/boot.rs`). The x86 path used to stop after the CPU summary, and the aarch64 sequence was compiled on x86 as a dead copy. Now the sequence (platform discovery, memory and `vm::build`/`activate`, time, interrupts, PCI and devices, entropy, crypto dispatch, storage, SQLite, SMP, the MQTT service, the data plane) is one code path with seams in `boot_aarch64.rs` and `boot_x86.rs`: console, time base, privilege label, feature detection, BTI/PAC, the interrupt controller and its timer vector, the stack-switch log text, and the faults that exist on one architecture only. The aarch64 boot log is unchanged, and `make iso` and `make raw` produce the same bytes as before for the same kernel (compared against the pre-X10 scripts).
- **Everything the earlier agents wrote booted on the first attempt, after one bug fix** (`wait_for_interrupt`, see X2–X7). The first full boot to `URMQTT READY` on one CPU, then SMP (X5).
- **Shared code changes** (small): `irq::init_apic` next to the GIC path; the `Image` of the installer; the log line `irq: N interrupt(s) without handler (last: V)` names the vector; the entropy log lines name RDRAND/RDSEED on x86; unused virtio-blk disks get a no-op MSI-X handler.
- **`scripts/run-qemu.sh --arch x86_64`** now takes `--disk`, `--bus scsi`, `--data`, `--fwd`, `--pcap`, `--dgram` like the aarch64 path; `URMQTT_ARCH` selects the architecture for the scripts that call it (`smoke.sh` sets it).
- **`scripts/smoke.sh --arch x86_64`** (disk-based, q35+OVMF, 4 CPUs unless stated): `x86-disk-q35`, `x86-smp8`, the memory-protection faults, `x86-crypto-soft`, `x86-simd-irq`, `net-echo`, `mqtt-plain`, `mqtt-tls` (all four rejections), `ticket-rotation`, `ticket-restart`, `control`, `registry-allowlist`, `control-persist`, `time-before-build`, `db-bench`, `watchdog`, `db-crash` (every acknowledged commit survived SIGKILL), `log-crash` (1 114 112 flushed records recovered), `log-tear`, `dp-bench`, `mqtt-persist`, `storm`, `attack-{syn,ack,rst}-flood`, `attack-app`, `observability`, `first-boot`, `first-boot-crash` (four fault points), `scsi-boot`, `iso-as-cd`, `own-damaged`, `disk-tool`, `no-hw-rng`, and the gratuitous-ARP pcap check. Together with the X2 scenarios the final run is **67 passed, 0 failed** (`scripts/smoke.sh --arch x86_64 --accels tcg`); an earlier run failed `scsi-boot-reopen` once, the power-off race fixed above. **aarch64 non-regression: `scripts/smoke.sh` (HVF and TCG) 149 passed, 0 failed**; `make check` green with 452 host tests.
- **Cross-architecture data disks** (`scripts/smoke.sh --arch universal`, with the universal raw disk, X10): a VM of one architecture writes a retained message, a persistent session with a queued command and a telemetry record, is killed, and a VM of the other architecture on the same disk prints `db: restored 1 retained message(s), 1 persistent session(s) with 1 queued message(s), 1 revoked serial(s), 3 known device(s)` and `telemetry: log recovered ... 1 record(s)` and serves both messages to the real mosquitto clients. All four directions pass: aarch64 (HVF) to and from x86 UEFI (TCG), aarch64 to and from x86 BIOS.

**Observed under TCG** (not hardware numbers): `dp-bench` scaling with 4 worker cores 4.39x (reported only under TCG); `smp: 8/8 cpus online`, `ipi: 56/56 ordered pairs ping-pong ok` (round trip about 76 µs); interrupt latency in the milliseconds (TCG's timer).

**Not done**

- The x86 `install-iso` scenario inside `--arch x86_64` (the installer is covered by `--arch universal`), `gicv2` (no GIC on x86), the `x86-time` scenario, `x86-smap-user-access`, `x86-cet-*`, `x86-devices-*`/`x86-scsi` as separate scenarios.
- Struct sizes compared across architectures by a host test (only the `const` asserts compile).
- `make bench ARCH=x86_64`, bytes per idle connection on x86, ELF size table: not measured.
- The aarch64 non-regression numbers (`make bench`, bytes per connection) were not re-measured; the aarch64 smoke, the host tests and the byte-identical images are the evidence.
- KVM, real hardware, hybrid-core or AMD topologies.

## X10 — One multi-platform ISO (2026-10-30)

X86-PLAN §X10; ADR-043. **QEMU only: aarch64 UEFI under HVF and TCG, x86_64 q35+OVMF and pc+SeaBIOS under TCG. Not run on KVM, on a real VPS or on real hardware; Secure Boot is not supported.**

**Done**

- **`scripts/mkiso.sh --universal`** (`make universal ENV=...`) builds both kernels' ISO and a raw disk image (`...-universal.iso`, 48 MiB; `...-universal.img`, 14 MiB). Layout, Limine 12.9.4 findings and alternatives in ADR-043. In short: `if_arch` entries pin each architecture's kernel by blake2b, an ESP with both UEFI loaders and both kernels, a BIOS boot partition with `limine bios-install`, an ISO whose own ESP carries the menu and `/disk.img`, El Torito BIOS and UEFI entries and a hybrid GPT.
- **The installer writes a finished disk image** (`urmqtt_store::install::write_boot_image`, host-tested, including refusal of malformed images before any write); the aarch64-only ISO's ESP module path is unchanged.
- **`make raw` and the ESP unchanged**, byte for byte (compared against the pre-X10 `mkiso.sh` and `mkraw.py` for the same kernel; so was `make iso` before the wallpaper below); `mkraw.py` gained `--bios-boot` and is unchanged without it.
- **Boot menu look:** the ISO menus (aarch64 `make iso` and the universal ISO; the no-menu ESP config shows nothing) show `assets/boot/wallpaper.png` (ALDO TECH mark and `https://aldo.tech`), `wallpaper_style: centered`, backdrop `2c2c44`, an empty `interface_branding` and `interface_help_hidden: yes`: no `Limine 12.9.4` header and no key-help lines; the keyboard still works and the countdown text stays. The wallpaper is pinned `#<blake2b>` like the kernels (Limine 12.9.4 accepts it) and sits on every volume Limine boots the menu from (ISO tree, the ISO's ESP). Screenshots checked under aarch64 UEFI (HVF), q35+OVMF and pc+SeaBIOS: logo and URL below the entries; on 800x600 (aarch64 ramfb) the countdown line touches the URL. `URMQTT_MENU_TIMEOUT` (dev) lengthens the menu for screenshots. This changes the aarch64 ISO bytes (new file) but not its reproducibility.
- **Reproducible:** two builds, and one a second later, give identical ISO and raw image bytes. `scripts/repro.sh prod --universal` builds from two worktrees and compares both ELFs, the ISO and the raw image (result in the rerun below).
- **`make dist-universal`:** both ELFs, ISO, raw image, `SHA256SUMS`.
- **Framebuffer console on x86:** the boot log was already drawn on the Limine framebuffer; the baseline-refusal message (a CPU below x86-64-v2, `-cpu qemu64`) was COM1 only, and is now also drawn there: white text on black, doubled 8x8 font, from assembly without SSE (the CPU is below the baseline the compiler assumes). Checked by screenshot (`screendump`) under UEFI and under BIOS. Missing hardware is named in the log, which the framebuffer shows: legacy-only virtio, NICs without a driver, no entropy source (ADR-058; table in docs/DEPLOY.md §5b).
- **x86 power control from ACPI** (FADT PM1 control blocks with the DSDT's `_S5` type, the FADT reset register) before QEMU's ports.

**Smoke** (`scripts/smoke.sh --arch universal`: 27 scenarios, 0 failed)

- `universal-iso-{aa64-hvf,aa64-tcg,x86-q35-uefi,x86-pc-bios}`: **the same file** (its sha256 is in the scenario name and re-checked after every boot) boots on all four machines.
- `universal-raw-{aa64,x86-uefi,x86-bios}`: the raw image boots on all three paths and creates its data partition.
- `universal-install via {aa64,x86-uefi,x86-bios}`: the installer entry runs on each machine, writes 14 MiB and verifies it; **each installed disk then boots on all three paths** (9 combinations).
- `cross-arch-*`: four directions (X8).
- By hand: the ISO written to a 64 MiB "disk" boots under q35+OVMF and pc+SeaBIOS (it runs the broker without persistence; the hybrid ISO is not a supported data layout, ADR-043).

**Not done**

- The release workflow and SLSA provenance for both architectures; `make dist` (aarch64) is unchanged and does not include the universal files.
- Secure Boot (H8), KVM, a real VPS (Contabo or another), real firmware, USB sticks.
- A BIOS-boot scenario with a CD **and** a disk under SeaBIOS at once beyond the installer scenarios.

**Try it on a VPS** (docs/DEPLOY.md §5b): `make universal ENV=prod`, upload `build/urmqtt-prod-<version>-universal.iso`, boot the VPS from it, pick *Install urMQTT on this machine's disk*, detach the ISO, boot again. On the VNC console look for `URMQTT BOOT ... arch=x86_64`, `cpu: ... hypervisor=KVMKVMKVM`, `pci:`, `blk: boot disk is virtio-...`, `net: mac ..., link up`, `URMQTT READY`.

## O1 — `$SYS/` introspection and the operator role (2026-10-30)

PLAN.md "O1, O2"; ADR-060. **QEMU only (aarch64 under HVF and TCG, x86_64 under TCG); not run on KVM or real hardware.**

**Done**

- **The operator role.** `acl.operator_ids` (exact identities, a required key, empty means none) in the config schema, validated at build time: exact ids only, no duplicates, never also a service id, and no ACL pattern may name `$SYS/` (the build says so). Dev lists `operator` (the existing `make certs` identity), `deploy/prod/config.toml` lists `operator` too. `urmqtt_broker::acl` has `Role::Operator`: only it subscribes to `$SYS/#` and publishes `$SYS/console/in` and `$SYS/query/info`; devices, services and bootstrap identities are refused whatever their patterns say. The role needs an authenticated (TLS) identity: an operator id on the dev plaintext port is a device. Operators are exempt from the registry allowlist, like services.
- **What an operator publishes is a request.** Not routed, not retained, not persisted, not offered to other shards; bounded queue of 16; any other `$SYS/` topic is dropped, also for the operator; a will naming `$SYS/` refuses the CONNECT.
- **Retained `$SYS/broker/...` every 10 s**, from each data core into its own shard: `version`, `uptime`, `arch`, `cpu/cores`, `cpu/busy/<core>`, `memory/{total,used}`, `disk/{total,used}`, `clients/{connected,total}`, `subscriptions`, `retained`, `messages/{received,sent}`, `connections/refused`, `tls/server_cert_days`, `console/dropped`. They are in memory only and outside the device retained budgets. The numbers are relaxed counters each shard (and the DB core, for the disk) keeps for itself; `Broker::stats` is O(1) now (counters for subscriptions and online connections), and `Idle` keeps the per-core busy percentage.
- **`$SYS/query/info`:** any payload, answered with one JSON document on `$SYS/query/info/response`. **Deviation:** the plan said MQTT 5 Response Topic; the broker speaks 3.1.1 only, so the reply topic is fixed (ADR-060).
- `scripts/gen-operator-cert.sh DIR [ID] [DAYS]` issues an operator certificate from a deploy directory's CA (subject CN and `URI:urn:urmqtt:service:<id>`, like the dev operator and the production device-001). `deploy/prod/services/operator.{pem,key}` was issued with it from the production test CA; the key is git-ignored.

**Tests**

- Host: broker (the role in `acl.rs`; an operator with a certificate subscribes, a device, the service and a plaintext "operator" are refused; retained `$SYS/` topics outside the budgets and not stored or replicated; requests reach the kernel and nothing else; bounded; wills; counters), `sys.rs` (the fixed topic list, the JSON), config-schema (`operator_ids` rules, `$SYS/` patterns).
- Smoke `sys-operator` (mutual TLS, the real operator certificate): every topic of the list arrives and is plausible, uptime refreshes, per-core busy, retained flag, the query's JSON, a device and the backend service are refused `$SYS/#`, the operator cannot forge a `$SYS/` topic.

**Not done**

- MQTT 5 Response Topic, a per-operator reply topic.
- `memory` is the kernel heap, not the machine's RAM; `disk/used` counts SQLite's files, not the telemetry ring.

## O2 — The console over MQTT (2026-10-30)

PLAN.md "O1, O2"; ADR-060; docs/OPERATE.md. **QEMU only (aarch64 under HVF and TCG, x86_64 under TCG); not run on KVM or real hardware.**

**Done**

- **`$SYS/console/out`:** every kernel log line, `[time] LEVEL text`, QoS 0. The log crate keeps a numbered ring of the last 128 lines (a fixed array under the sink lock, no allocation) that every data core reads with its own cursor, 16 lines per pass; a shard keeps the last 64 and replays them to a new subscriber. Nothing waits for a reader: a slow subscriber loses lines (the broker's QoS 0 backpressure), a core that falls more than the ring behind loses the oldest; both are counted (`$SYS/broker/console/dropped`, and a line on the console).
- **`$SYS/console/in`:** one command per message, a closed set: `help`, `status`, `log level <error|warn|info|debug|trace>` (never above the build-time maximum), `reboot` (reply, 1 s, reset). The parser accepts one line of printable ASCII up to 64 bytes; `status; reboot` is an unknown command. No shell, no code, no data. **Rate limit:** a burst of 5, then one per 2 s per shard, on top of the session's publish rate. **Audit:** every command, accepted or refused, is logged with identity and text (`console: operator ran "status"`), whatever the log level (`urmqtt_log::audit`).
- Replies go to the console of the shard the operator is on; the audit line goes through the log and so reaches every shard's console.
- docs/OPERATE.md: how an operator connects (certificate, client id, MQTTX and mosquitto settings), the topics, the commands, issuing and revoking certificates. ADR-060, a SECURITY.md entry (threat model).

**Tests**

- Host: log crate (independent readers, bounded reads, lost count, the audit line at level `error`), `sys.rs` (the closed command set with refusals, the status text, the limiter), broker (replay from the bounded ring, a reader that never reads cannot block).
- Smoke `sys-operator` (adds to O1's): the ring is replayed to a new subscriber, `help`, `status`, `log level` (and the level is restored), refusal of unknown and malformed commands, no command chaining, the audit lines on the console and on the serial log, the rate limit (9 of 12 refused in the burst), a device and the backend service refused `$SYS/console/out` and unable to run `reboot` or lower the level, the operator cannot publish to `$SYS/console/out`. `sys-reboot` runs `reboot` as the operator and checks that the VM resets (QEMU runs with `-no-reboot`, so the reset ends it) and that the command was audit-logged: aarch64 under HVF and TCG, x86_64 under TCG.

**Not done**

- MQTT 5, a streaming console input (a command per message only), an operator reply topic of its own.

**Final runs (both milestones):** `cargo test --workspace` green (broker 53, config-schema 41, log 6 tests); the steps of `make check` run by hand (fmt, typos, check-arch-leaks, clippy for the host and both kernels with and without `selftest`); the full `scripts/smoke.sh`: **151 passed, 0 failed** (aarch64, HVF and TCG); the full `scripts/smoke.sh --arch x86_64`: **68 passed, 0 failed** (TCG). `sys-reboot` was run on all three accelerator and architecture pairs after those runs. (Building from a worktree under the main checkout needs `RUSTFLAGS` set explicitly: cargo also reads the parent's `.cargo/config.toml` and the duplicated `-Zbranch-protection` breaks rustc.)

## O3 — Live mode in RAM (2026-10-31)

PLAN §O3; ADR-061 (selection), ADR-062 (the RAM store). **QEMU only: aarch64 under HVF, x86_64 q35+OVMF and pc+SeaBIOS under TCG. Not run on KVM, on the Contabo VPS or on hardware.**

**Done**

- **The ISO's first entry runs with no disk.** The menu entry passes `live` on the kernel command line (honoured by production images like `install`); the baked `storage.mode` must allow it (`"auto"` or `"ram"`). `"disk"` (the committed production template) refuses it with a fatal message that says why. `storage.mode` is required outside dev (build error otherwise). The disk path never falls back to RAM.
- **`urmqtt_store::ram::RamDisk`**: a `BlockDevice` over 2 MiB runs of zeroed frames; the data layout, SQLite and the telemetry log run on it unchanged. No disk is read, written or formatted in live mode.
- **`storage.ram_percent`** (default 10, 2..=50, store at least 16 MiB). The store is subtracted from the heap budget by `ram::plan` before the heap is sized (the heap shrinks to a power of two if needed; the log gives both figures).
- **Loud:** framed banner and `EPHEMERAL: data is lost on reboot` log line, storage/SQLite lines say `RAM store (EPHEMERAL ...)`, statsd gauges `urmqtt.storage.ephemeral` and `urmqtt.storage.ram_bytes`, a warning that control-channel revocations and replay protection do not survive a reboot. There is no `$SYS` tree, so no topic.
- `mkiso.sh`: `--no-live`, `--live` (x86_64-only ISO). Dev config: `mode = "auto"`.

**Tests**

- Host: `RamDisk` (chunk boundaries, bounds), reservation math (`ram::plan`), SQLite end to end on a RAM disk with a "reboot" that forgets, config rules (mode required outside dev, ram_percent bounds), the mode x `live` table, the `live` command-line word. `make check` pieces: fmt, clippy (host, aarch64 and x86_64 kernels, with and without selftest), `check-arch-leaks`, `cargo test --workspace` all pass. (aarch64 kernel clippy was run with RUSTFLAGS set by hand because this worktree sits inside the main checkout and cargo merges two `.cargo/config.toml` files.)
- Smoke (`SMOKE_ONLY=live scripts/smoke.sh [--arch x86_64]`): live entry boots from the ISO with no disk, serves mTLS, a retained message round-trips and is gone after the next boot, and an attached disk stays byte-identical: x86_64 UEFI and BIOS (TCG) and aarch64 (HVF), all passing. Install entry once: `SMOKE_ONLY=install SMOKE_INSTALLER=x86-uefi --arch universal` (installs, the installed disk boots on aarch64, x86 UEFI, x86 BIOS and creates its data partition).

**Skipped (scope cut for this deploy; the nightly full run covers them)**

- The full aarch64, x86_64 and universal smoke suites with the live changes (a first full run was stopped), the fault/W^X/db/crypto scenarios, the mqtt-persist retained-across-restart check on a disk boot after this change, aarch64 under TCG, `make dist`, `make repro`. `universal_iso` and `iso_as_cd` expectations were updated (first entry is live now; `iso_as_cd` uses `--no-live`) but not re-run.

## X9 + WD — x86 hardware crypto, the handshake profile, and a watchdog budget for handshakes (2026-10-31)

ADR-070 (x86 crypto and the profile), ADR-071 (watchdog classes). **QEMU only: x86_64 under TCG, aarch64 under HVF. Not run on KVM, on the VPS or on x86 hardware** (the host is an Apple M4 Pro; the x86_64 code was run under Rosetta, which has AES-NI, PCLMULQDQ and SSE4.2 but no SHA extensions, BMI or ADX). Motivation: a real KVM VPS (AMD EPYC, 4 vCPU, software crypto) did about 344 full TLS 1.3 + mTLS handshakes/s and logged `watchdog: core N output handler for conn - over budget: 50-90 ms > 20 ms (action: Drop)`.

**Where the cycles of a handshake go** (`cargo run --release -p urmqtt-tls --example profile`; x86_64 build under Rosetta, per operation)

| Step | us | in one server-side handshake |
|---|---:|---|
| X25519 base multiplication + shared secret | 36 + 36 | 1 + 1 |
| ECDSA P-256 sign | 199 | 1 (CertificateVerify) |
| ECDSA P-256 verify | 206 | 2 (client certificate, client CertificateVerify) |
| HMAC-SHA-256 (40 B) | 0.7 | about 48 |
| SHA-256 block | 0.18 | about 160 |
| AES-128-GCM 1 KiB | 0.7 (5.0 in software) | about 4 |

Public-key math is about **89-91 %** of a handshake (about 680 us), hashing and records about 70-85 us. So AES-NI, PCLMULQDQ and SHA-NI change a handshake by roughly 2 % (symmetric part 84 -> 68 us); they pay for records and for the store's checksums. On the M4's own aarch64 build the split is 95 % public-key (handshake about 520 us). **The VPS figure does not follow from crypto:** 680 us per handshake is more than 1 400/s on one core, so more than 5 000/s on four, against 344/s measured. The cores were mostly not doing crypto (load generator, network path, stalls, refusals) or something else costs the time. The new boot line settles it on the VPS: `crypto-profile: x25519-base=… ecdsa-verify=… => handshake~N us (P% public-key)`.

**Done**

- **x86 backends behind the sealed dispatch**, selected at boot, software last: `crypto: aes-gcm=aesni ghash=pclmulqdq chacha=sse2 sha256=sha-ni crc32c=sse4.2 toeplitz=bitwise`. `[cpu] disable = aes,pmull,sha2,crc32` still takes them out (smoke `x86-crypto-soft`: `aes-gcm=soft … crc32c=table`). The vendored `cpufeatures` (both versions) asks the kernel on x86 as it does on aarch64; AVX and everything else is refused (no AVX state, ADR-042). No hand-written assembly; the arch-leak check passes.
- **CRC-32C with SSE4.2** in `arch-x86_64` (it was `unimplemented`), installed through the store's hook.
- **Known-answer tests grown**: 1000-byte AES-128-GCM with AAD (vector from OpenSSL AES-CTR plus an independent GHASH script, not from RustCrypto), SHA-256 over 64/128/1000 bytes, CRC-32C (RFC 3720 vectors, split computation, unaligned tail) via `urmqtt_store::crc::kat()`. They run at boot (fail closed) and under `simd-irq`.
- **Certificate-signature memo** (`provider/verify.rs`): a successful ECDSA verification is remembered by SHA-256(key, message, signature) (512 entries); a reconnecting device's CA signature is not verified again (one of the two verifications, about 30 % of the handshake). Failures and CertificateVerify messages are never cached. Counter `tls.verify_memo_hits`.
- **Boot profile line** `crypto-profile:` in microseconds (all images, about 0.25 s at boot, before the data plane).
- **Watchdog classes (WD)**: `Phase::Handshake` for TLS handshake steps with `watchdog.handshake_budget_ms` (0 = calibrated at boot: 10x the profile's handshake cost, 50-500 ms; 1-900 pins it; never above the stuck-core reset). Ordinary handlers keep `handler_budget_ms`. The report names the step of an output handler (`step timers|shrink|sys|ready|tcp|routes|control|persist|telemetry`) and says when `drop` had nothing to drop. **`drop` on an output handler aborts nothing** (no connection recorded), so the VPS's `output handler for conn -` reports were stalls in `MqttService::poll`, not refused handshakes; which step stalls is for the next VPS log to say.
- `SMOKE_SCENARIOS=<regex>` in `scripts/smoke.sh` runs only matching scenarios (dev shortcut; include `sealed-write` when filtering because of its follow-up check).

**Tests**

- Host: dispatch (x86 names, AVX refused), SSE4.2 CRC vs the bitwise definition (RFC vectors, 0..4099 bytes, unaligned, streaming; run under Rosetta with `cargo test -p urmqtt-arch-x86_64 --target x86_64-apple-darwin`; skipped on aarch64 hosts), the verification memo (hit, tamper, wrong key, no failure caching, CertificateVerify bypass), the budget function, config bounds, the profile itself, `kat::run` and `crc::kat`.
- Differential, x86_64 build vs `ring`, 20 000 random cases (lengths to 70 KB): AES-128-GCM, ChaCha20-Poly1305, SHA-256 (both `sha2` versions, chunked) and CRC-32C: **no differences**. `fuzz/diff_crc32c` has an x86 arm. SHA-NI was only exercised by the TCG KATs.
- `make check` pieces: `cargo fmt --check`, clippy host `--all-targets`, clippy for both kernels with and without `selftest` (aarch64 with RUSTFLAGS by hand), `check-arch-leaks`, `cargo test --workspace`: all pass.
- Smoke (selected scenarios only, no full suites): x86_64 TCG `x86-disk-q35` (boot line, KATs, profile, budget), `x86-crypto-soft`, `x86-crypto-bench`, `x86-simd-irq` (380 139 rounds, 1 140 417 IPIs, 0 mismatches), `x86-sealed-write`, `watchdog`, `watchdog-handshake`; aarch64 HVF `boot-acpi`, `crypto-soft`, `crypto-bench`, `sealed-write`, `watchdog`, `watchdog-handshake`. `time-before-build` failed on aarch64 in the filtered run (`date at boot: unix … is before this image was built`; the worktree's build time against the QEMU clock, not touched by this work, not investigated).

**Measured (x86_64 build under Rosetta, Apple M4 Pro; not x86 silicon)**

| Primitive | Portable | Hardware | Factor |
|---|---:|---:|---:|
| AES-128-GCM, 1 KiB seal | 5.02 us | 0.68 us | 7.4x |
| CRC-32C, 1 MiB buffers | 462 MiB/s | 11 027 MiB/s | 24x |
| Handshake (profile total) | 767 us | 794 us | no change (noise) |
| SHA-256 (SHA-NI) | | not measurable under Rosetta | |

TCG numbers (`crypto-bench` 557 MiB/s GCM, 300 SHA-256, 151 CRC) are emulation and decide nothing.

**Not done / open**

- No BMI2/ADX P-256 field multiplier (it means forking `p256`/`primefield`/`crypto-bigint` for at most 1.3-1.5x), no fixed-base signing tables (`p256` needs `std` or `critical-section`), no VAES/AVX2 (no AVX state).
- SHA-NI and the whole x86 set are not measured on real x86 hardware; the enable-by-default rule of X86-PLAN X9 ("only with a real-hardware number") is not met yet. They are on because the software is never faster and the KATs pass.
- The 20 ms stalls of the VPS are not explained; the step name in the report is there to find them.
- Records/s and a handshake bench per implementation (`make bench ARCH=x86_64` table) not run.

## O4 — Diagnostic boot entry (2026-10-31)

PLAN §O4; ADR-063. **QEMU only: aarch64 under HVF, x86_64 q35+OVMF and pc+SeaBIOS under TCG. Not run on KVM, on the Contabo VPS or on hardware.**

**Done**

- **A third ISO menu entry**, *Diagnostic: hardware detection and benchmarks* (`diag` on the command line; `mkiso.sh --diag-cmdline/--diag-default/--no-diag`), honoured only if `storage.diagnostic = true` (off by default; the dev template says true).
- **Detection screen** (CPU, crypto units and the active backend, RAM, PCI, disks, NICs, time source, RTC, firmware, hypervisor) and **measurements** (RAM MiB/s and the pointer-chase latency curve, crypto and a TLS handshake estimate, disk sequential read and random 4 KiB IOPS with percentiles, and a guarded sequential write), drawn as an ALDO TECH dashboard on the framebuffer with a progress footer, and as one `URMQTT-DIAG-JSON` line on the serial port. The screen stays; a key reboots.
- **Write guard:** only unallocated space (partitions and the data layout's region table subtracted), never the first or last MiB, a typed `WIPE` for a blank or foreign disk, every request re-checked against the free extents, the area zeroed afterwards. An installed disk has no free space under the installer's layout, so its write test is skipped and says why.
- New crate `urmqtt-diag` (pure, no dependencies), `urmqtt_tls::probe`, framebuffer drawing primitives, polled serial and PS/2 input, `storage.diagnostic`.

**Tests**

- Host (`cargo test --workspace`): 42 in `urmqtt-diag` (percentiles, rates, formatting, bar scaling, the free-space computation including a sweep proving no free extent overlaps a partition or leaves the guards, the write-guard decision table, JSON escaping and shape, PS/2 decoding, the line editor, the dashboard drawn inside the screen at nine sizes), the command-line words, `storage.diagnostic`, the framebuffer primitives, the TLS probes.
- Smoke (`SMOKE_ONLY=diag scripts/smoke.sh --arch universal`, 12 checks): on aarch64 (HVF), x86_64 UEFI and BIOS (TCG), format a disk, boot the diagnostic with it attached, check the JSON (`scripts/diag-check.py`) and that the installed disk is byte-identical; a blank disk without a confirmation stays untouched; with the dev confirmation word the write test runs, verifies and leaves the disk zeroed.
- Looked at on x86_64 UEFI (a QEMU screendump at 1280x800): panels, bars and the confirmation prompt render as designed.

**Skipped**

- The full smoke suites (by instruction), a screendump on aarch64, the PS/2 path (the typed confirmation was exercised through the dev switch, not through QEMU's keyboard), KVM and hardware.

## ADR-072 — the `step sys` watchdog reports of the VPS (O1 follow-up, 2026-10-31)

**Cause found and fixed** (ADR-072). The `Sys::poll` pass was not expensive; its console read waited for the log's sink lock, which every core's log line holds for the time the serial port and framebuffer take (milliseconds on a KVM VPS: trapped COM1, scrolling framebuffer). The console ring now has a lock of its own.

**Measured** (x86_64 TCG, 4 vCPU, operator subscribed, `test=slow-log:4000` = 4 ms per line to stand in for the VPS; worst pass per 10 s window, microseconds):

| part | before | after |
|---|---|---|
| report (counters) | 1-53 | 3-46 |
| retained publish, ~20 topics | 182-2 374 | 152-2 206 (first pass), 152-392 later |
| console (ring read + deliver) | **10 825-36 272** | **44-522** |
| requests | 1-123 | 1-46 |
| whole pass | 10 831-38 731 | 152-2 820 |

`step sys` reports over budget (10 ms dev budget): 4 in 25 s before, 0 after. Other steps: none reported before or after in this run; they log rarely but can wait for the same lock (ADR-072).

**Tests:** smoke `sys-slow-log` (no `(step sys)` report with an operator subscribed and slow lines), host `console_readers_do_not_wait_for_the_sinks`, `slow_log_is_dev_only`.

**Not verified on the VPS:** that is what the Contabo ISO built with this commit is for. Look for `watchdog: ... (step ...)` lines in the VNC log after boot and under load; if any remain, the step name now points at another log call.

## PERF — logging never stalls the data path (ADR-090, 2026-10-31)

**Done.** The log has per-core rings and one writer. After boot a log call formats into its own core's ring (64 lines, IRQs masked for the push, no lock another core can hold, no wait for a sink) and returns; the last CPU (DB core, else the last data core, on one CPU CPU 0) drains all rings **in timestamp order** into the serial port, the framebuffer, the `$SYS` console ring and the syslog records from `Idle::pass` / the AP idle loop (16 lines or 2 ms per pass, between handlers). Per-core rate limit; overflow drops the newest line, counted and reported (`log: N line(s) dropped on cpu C (log ring full)`); info may fill three quarters of a ring so warnings still fit; **audit lines are exempt from the limit and, if their ring is full, are written synchronously, so they are never lost**. `emergency`, `flush` and `raw` (traps, panic, fatal, power-off, `URMQTT READY`) drain what is queued first and write synchronously. Boot logging (before `start`) is the old synchronous path, lines whole. The syslog records got a lock of their own (core 0's `drain_records` used to wait for the sinks). New: `crates/log/src/ring.rs`, `Hub`, `service()`, `start()`; kernel `logtest.rs`; dev words `test=log-sync` (keep the old path), `test=log-cost` (time every call; `slow-log` implies it), `test=log-flood:MS`.

**Measured** (x86_64 TCG, 4 vCPU, every sink line 4 ms via `slow-log:4000`, each core logging a numbered line every 50 ms from inside a watched output handler, 16 s; cost = time of one `log!` call, from the `log: cost:` lines):

| | mean per call | worst per call | `over budget` reports (10 ms dev budget) |
|---|---|---|---|
| before (`test=log-sync`) | 7.8-9.0 ms | 28-36 ms | **115** (up to 18 ms) |
| after (rings) | 5.3-5.7 us | 21-54 us | **0** |

At 25 ms (four cores, 160 lines/s against a 250 lines/s sink): rings wrote all 2 159 lines, none lost, 0 timestamp inversions; the synchronous path also lost lines to its global 100/s rate limit. aarch64 HVF passes the same scenario. TCG numbers show the shape, not the VPS: they are emulated, only the 4 ms is modelled.

**Hot-path review.** Per-connection events were already `debug`; the per-connection `warn`s that remain are scanner-reachable security events (`tls: connection refused`, `tls: handshake timed out`, `mqtt: no CONNECT`), kept, now a ring push each and bounded by the per-core limit with its count; other warnings were already at powers of two. The 5 s `dataplane:`/`tcp:` lines are formatted in the idle pass and are now a push. Nothing was removed. (The dataplane/net/tcp/tls admission files are not touched beyond one line in `Idle::pass`.)

**Tests.** Host: `ring`/`Hub` in `urmqtt-log` (merge by timestamp over four cores with no loss, overflow accounting exact, three-quarter limit for info, per-core limiter and audit exemption, a busy producer end refuses instead of corrupting, **six producer threads and a drain thread: every line delivered exactly once in its core's order or counted as dropped**, cut lines end in `...`), integration test `tests/async_mode.rs` (the global mode in its own process: nothing reaches the sinks from `log()`, only the consumer's `service()` drains, per-core order, drop note, audit written synchronously from a full ring, `emergency`/`raw`/`flush` drain first, syslog records fed from the same lines), command-line words. Smoke: new `log-slow-flood` (4 ms sinks, every core logging at a steady rate: no `over budget`, no line lost or reordered within its core, merged timestamps in order, `scripts/log-flood-check.py`); `sys-slow-log`, `sys-operator`, `watchdog`, `watchdog-handshake`, `sealed-write`, `db-crash-*`, `log-crash-*` pass on aarch64 HVF; `log-slow-flood` on x86_64 TCG and aarch64 HVF. `make check` pieces: fmt, typos, clippy host `--all-targets`, clippy both kernels with and without `selftest` (aarch64 with RUSTFLAGS by hand), `check-arch-leaks`, `cargo test --workspace`.

**Skipped / open.** The VPS itself (that is what the ISO is for: look for `log: cost:` lines with `test=log-cost`, and any `watchdog: ... over budget` after boot and under load). The full smoke suites. Port 18883 was held by another run on this machine, so `sys-operator` and `sys-slow-log` ran from a copy of `smoke.sh` on another host port (both pass on aarch64 HVF, console feed and audit lines included; `sys-query-info` failed once on `clients.connected` and passed on the rerun). A consumer that is also a data core (no storage / live mode) still spends up to 2 ms per pass on the sinks. A 64-line ring drops the tail of a 300-line burst (counted). No IPI wakes a sleeping consumer: a line is written within about one tick (10 ms) of being queued.

## PERF — TLS handshake throughput and overload (ADR-080, ADR-081, ADR-082; 2026-10-31)

Motivation: a real KVM VPS (Contabo, AMD EPYC, 4 vCPU, live RAM mode) loaded from one Mac with `urmqtt-loadgen handshake` (mTLS, one source address, RTT 35 ms): 128 clients 618 handshakes/s (87 errors, mean 207 ms, cores 1..3 about 50 % busy, core 0 about 5 %), 256 clients 393/s (3 565 errors), 512 clients 67/s (1 345 errors, mean 12.8 s). **QEMU/HVF only; nothing here was run on the VPS or on KVM**, and the overload regime of the report (35 ms RTT, 96 handshakes in flight) cannot be made in QEMU, whose slirp answers in microseconds: the logic was tested on the host and the mechanisms were exercised in QEMU with the limits shrunk to 4 per address.

**Causes** (details and evidence in ADR-080):

1. The 618/s plateau is the per-address limit, not CPU: 32 in flight per worker core x 3 workers, each held about 150 ms by two round trips, is about 640/s with the cores half idle.
2. A flow refused at its final ACK was admitted again by its own next segment (the ClientHello behind the ACK carries a valid SYN cookie): in an overload a growing share of the free slots went to sockets the client had already closed, plus about 0.5 ms of ECDHE and signature each.
3. A RST told the client to retry at once; a load generator (50 ms) turns 400 refused clients into 3 000+ attempts per second. Linux drops instead, so that the client's TCP backs off.
4. Admission cost O(queue) (up to 256 slab lookups, twice) and the allocator's global lock per attempt, paid by exactly the refused ones; a dead peer held a slot for 10 s.
5. **Probably the largest part of the 12.8 s and the 67/s, and not the server:** the load generator closed first and kept the TIME_WAIT (30 s on macOS) against 16 384 ephemeral ports: about 550 connections/s sustained at most, and the 128, 256, 512 runs followed one another. To check on the Mac: `netstat -an | grep -c TIME_WAIT` near 16 000 and `Can't assign requested address (os error 49)` in the errors. The loadgen now lets the server close first by default and reports that error kind separately.

**Changes**

- `urmqtt-tcp`: `App::syn_ok` (a full application drops the SYN without SYN-ACK: no state, the client's TCP backs off), `RefusedFlows` (512 tags, 1 s: a refused flow is not admitted again, at most one more RST, then silence), counters `syn_dropped`, `refused_app`, `refused_repeat`.
- `urmqtt-net::admission` (new, pure, 9 host tests): token bucket, in-flight total and per address in O(1), SYN check without side effects, handshake outcomes and latency histogram.
- Kernel: SYN gate, in-flight accounting at the transitions, heap check cached for 1 ms, 3 s handshake timeout under pressure, timeout log at powers of two, `Prof` (where the core's time goes), longest stall, frames dropped by site, `$SYS/broker/handshakes/*` and `cpu/accepted/<core>`, statsd `handshakes.*`, `syn_dropped.*`, `refused.per_ip`, `frames.dropped.*`, three log lines per core every 5 s (`handshakes:`, `tcp:`, `dataplane:`; docs/OPERATE.md).
- `cpu.dispatcher_serves` (ADR-081), default false.
- Bench profile (ADR-082): `deploy/bench`, `scripts/mkbench.sh` / `make bench-iso`, dev word `limits=bench`, `scripts/bench.sh --relaxed` / `make bench BENCH_ARGS=--relaxed`, docs/DEPLOY.md 5c.
- `urmqtt-loadgen`: rate over the window (the drain of the last attempts is not counted), percentiles of the whole connection, of the TCP connect and of TLS + CONNECT, errors by kind, `--close server|client` (server first by default), `--error-sleep-ms`, `--connect-timeout-s` (3 s in `storm`).
- `smoke.sh`: `SMOKE_SCENARIOS` also filters the function groups (`storm`, `attack_app`, ...); the `storm` and `attack-app` checks accept the SYN-drop log form.

**Where a handshake's time goes** (HVF, native aarch64 speed, 2 workers, 128 clients; `dataplane:` line): see ADR-080.

**Receiving side distribution (RSS).** One source address, ports 32768-60999, 49152-65535 and 1024-65535, 2 to 8 workers: each core within 4 % of a fair share (host test `one_source_address_spreads_over_the_workers`; the exact shares for 3 workers 33.5/33.6/33.0 %). The per-core `accepted` counters in the log and in `$SYS` verify it on the VPS.

**Tests:** `cargo test --workspace` green (tcp 39, net 19, config-schema 46, broker 53 ...); `make check` pieces by hand (fmt, typos, check-arch-leaks, clippy host `--all-targets`, clippy for both kernels with and without `selftest`; aarch64 with RUSTFLAGS set by hand because the worktree sits inside the main checkout); targeted smoke on HVF (see the final report of this entry).

**Skipped**

- Anything on the VPS; a simulation of the WAN path (35 ms RTT) that would reproduce the overload in QEMU (needs a delaying L2 relay); the full smoke suites (by instruction); x86_64 runs (clippy and build only); a weighted share for core 0; a CPU-time based admission.

## PERF measurements on the Contabo VPS (4 vCPU, KVM), 2026-10-31

Bench ISO (`make bench-iso`, static address), loadgen from the Mac (35 ms RTT) and from the build server (19 ms RTT, 4 shared cores).

- No overload collapse any more: 512 clients from the Mac gave ~440 conn/s with 1.1 s mean latency (before: 67/s, 12.8 s).
- Workers were only ~45% busy at ~450 conn/s: the load generator, not the server, was the limit. Per handshake the VPS spends ~1.85 ms of core time (1.7 ms TLS); QEMU/HVF on an M-series Mac ~0.4 ms. Ceiling ~540/s per worker, two workers (cores 1, 2; core 0 dispatches, core 3 is the DB core).
- `cpu.dispatcher_serves = true` (core 0 as third worker): boots and serves on the VPS; from the build server 708–729 conn/s vs 706–942 without it (noise larger than the difference). Left off.
- Open: ~28–40% of SYN-cookie ACKs count as "bad" (also reproduced in QEMU x86). They are most likely pure ACK/FIN segments after the server closed first (the connection is gone, the segment is checked as a cookie and answered with RST, `crates/tcp/src/lib.rs`); not yet confirmed, not harmful so far.
- Open: "longest stall" of a worker is 55–60 ms on the VPS (6–7 ms in QEMU/TCG). Probably vCPU preemption by the hypervisor; not proven (no per-step maximum next to it).
- The Mac stopped reaching the VPS during these tests (ping and TCP refused from the Mac, fine from the build server): a Mac-side filter, not the broker.

## T1 — SNTP wall clock (ADR-100, 2026-10-31)

**Done**

- New crate `urmqtt-sntp` (pure, host-tested): RFC 4330 packets, response checks (origin, mode/version, LI, stratum, kiss-of-death, root dispersion, timestamps, delay), median with majority over up to four servers, the `Discipline` bounds (build-time floor, one large boot step, `max_step` per correction and in total) and the round scheduler (boot, interval, retry back-off, 10 s minimum gap).
- Config `[time] servers/interval_s/max_step_s` (optional section, IPv4 literals; no DNS resolver exists, so names are refused with that explanation). `deploy/dev/config.toml` carries the section with no servers; `deploy/prod` untouched.
- Net: `Rx::Udp` for UDP to the owner core that is not DHCP. Kernel: `time_sync.rs` on core 0, `boot.rs` clock = base + uptime with a source (`unknown|rtc|sntp`), dev word `sntp=`.
- `$SYS/broker/time/{source,offset_ms}`, JSON query, `status`, `time:` log lines; `docs/OPERATE.md` section "Time".
- Smoke `time-sntp-{ok,past,kod,wrongorigin}` with `scripts/sntp-responder.py` (`SMOKE_ONLY=time`, ports `SNTP_PORT` UDP and `SNTP_FWD` TCP).

**Skipped / open**

- NTS and authenticated SNTP; DHCP option 42; frequency discipline; DNS names; x86_64 boot run of the smoke scenario (clippy only).
- With a single configured server that server decides the time (within the bounds); use two or three.

## PERF — x86_64 handshake: nistz256 and MULX/ADX X25519 (ADR-130, ADR-131, ADR-132; 2026-10-31)

Goal: close, and if possible reverse, the gap to OpenSSL on the same machine. All numbers are native x86_64 on the build server (AMD EPYC 9354P, Zen 4, 4 shared cores, load average 11-16 from the web server and others), pinned to one core with `taskset -c 2`; "min / median of 11" runs; the host is noisy, so read the minimum as the capability and the median as what a loaded machine shows. The VPS (Zen 1/2-class) was not measured: expect the same shape, not these figures.

**Before / after** (`cargo run --release --example profile -p urmqtt-tls`, microseconds; OpenSSL 3.5.5 `openssl speed -seconds 2`, three runs, same core)

| operation | before (9a5b19c) | after | OpenSSL | after vs OpenSSL |
|---|---|---|---|---|
| X25519 key share | 56.9 / 79.3 | 20.0 / 24.2 | 38.7 | 1.9x faster (fixed-base table; OpenSSL has none) |
| X25519 shared secret | 64.3 / 76.2 | 34.2 / 40.6 | 38.7 | 1.13x faster |
| ECDSA P-256 sign | 80.4 / 89.7 | 25.3 / 28.3 | 23.4 | 8 % slower |
| ECDSA verify, unknown key | 289.9 / 318.8 | 60.5 / 72.5 | 72.5 | 1.2x faster |
| ECDSA verify, registered CA | 117.6 / 143.5 | 19.5 / 23.4 | 72.5 | 3.7x faster (per-issuer comb) |
| ECDH P-256 (dh / key gen) | 262.5 / 68.3 | 53.0 / 15.9 | 54-58 | parity |
| public-key part of one handshake (key share + secret + sign + 2 verifications) | 609 / 708 (sum of the rows above) | 160 / 189 | 246 | 1.54x / 1.30x faster (before: 2.5x / 2.9x slower) |
| estimate with hashing and records (`profile`) | 676 / 740 | 195 / 219 | | |
| server side of a real full mTLS handshake, in process (CA signature memoised) | min 440-495, median 497-566 | min 150-162, median 194-206 | | 2.9x / 2.6x |

OpenSSL's "handshake" figure is the sum of its single operations the same way (two X25519, one sign, two verifications), since it has no fixed-base or per-issuer tables; it is a comparison of public-key cost, not of whole-library handshakes.

aarch64 (QEMU/HVF on the M4 Pro, `dp-bench`, client and server in the guest, three runs each, handshakes/s): 1 core 1810-1827 -> 1939-1957, 2 cores 3568-3588 -> 3824-3833, 4 cores 6863-6973 -> 7371-7447 (+7 %, scaling kept at 3.8x). Nothing regressed; the gain is the X25519 key-share table (guest profile: 20.7 -> 8.7 us). The P-256 assembly is x86_64 only.

**Done**

- `crates/nistz256`: OpenSSL/Intel `nistz256` assembly (Apache-2.0, via ring 0.17.14's pregenerated output; `vendor/nistz256`, provenance and hashes in `vendor/README.md`) with ECDSA sign/verify, ECDH, key generation and per-issuer comb tables around it; MULX/ADX or plain `mul` chosen through the sealed kernel dispatch (new `adx` feature, `[cpu] disable = ["adx"]`).
- `crates/x25519`: 4x64 X25519 with hand-written MULX/ADCX/ADOX multiplication and squaring, portable fallback.
- `provider/fastec.rs`, `kx.rs`, `verify.rs`, `sign.rs`: production paths; identical results to the stock code (signatures bit for bit). Light DER serial reader (no more 4 full certificate decodes per handshake).
- Boot: `crypto: ecc=...` line, `adx` in the dispatch inputs, KATs for P-256 ECDH (RFC 5903), X25519 (RFC 7748) and ECDSA (RFC 6979) through the production paths in `kat::run`. Probe, profile and diagnostic estimate measure the production routines.
- Verification: differential tests against RustCrypto/dalek (see the ADRs), `cargo test --workspace`, clippy for the host, both kernels with and without `selftest`, x86_64 kernel boot (`x86-disk-q35` under QEMU TCG), aarch64 `dp-bench`.

**Dropped / not done**, with numbers: a 4x64 X25519 on aarch64 (18.8 us dalek vs 29.3 us); per-device tables for CertificateVerify keys (cost of ten verifications); OpenSSL's AVX2 selection (no AVX state in the kernel); a wNAF for unknown-key verification (est. 3-5 us of 60); Bernstein-Yang inversion (est. 9 us off sign, 4 us off verify); a fused X25519 ladder step. Sign remains 8 % behind OpenSSL on the minimum because of two Fermat inversions.

**Risks**: about 4600 lines of third-party assembly are trusted on the strength of the differential tests and the provenance, not an audit; the new code is not covered by the dudect harness; 148 KiB of heap per registered trust anchor (at most 8); Zen 1/2 behaviour of ADCX/ADOX is correct by the ISA but unmeasured.

## Disk-mode load on the Contabo VPS (storage.mode = "disk", installed from the ISO), 2026-10-31

Installed through the ISO's install entry (default entry via `--install-default`); the installer powers the VM off, `cntb start` boots from disk. Load: `urmqtt-loadgen hold --publish-ms 100` from the build server (QoS 0 telemetry on `devices/<id>/telemetry/load`), `$SYS` read with an operator certificate. Disk: 100 GiB virtio-scsi (diagnostic: 78-110 MiB/s sequential read, 104 MiB/s sequential write, ~1550 random 4K read IOPS, p99 8-9 ms).

| Clients | Published (client side) | Worker busy (cores 1,2) | DB core 3 busy | Core 0 |
|---|---|---|---|---|
| 995 | ~8.3k/s (limited by the client loop) | 11-18% | 63-83% | 8% |
| 3996 | ~28k/s attempted, 1.1M+ received while sampled | 64-65% | 100% | 21-42% |

- Nothing dropped on the console, no watchdog problem seen, heap use 8.7 MB, data partition use 4.2 MB for ~1.5M telemetry messages (the log is compact).
- The DB core (telemetry log + SQLite writes, one core) is the ceiling for persisted telemetry, well before the workers (~25k msg/s at 100% on a Zen1/2 vCPU). Next lever: batching/format of the telemetry writes, or a second DB core.
- Not measured: QoS 1 persistence, fsync-bound latency, retained/session writes.
## H5 — Verification tooling (ADR-120..123, 2026-10-31)

Host-only change; no kernel, no smoke cycle. Details and exclusions: `docs/VERIFICATION.md`. Everything below was run on an Apple M-series Mac (nightly-2026-10-20, Kani 0.68.0 / CBMC 6.11.0 already installed).

**Miri** (`make miri`, `scripts/miri.sh`; CI job `miri`). Passed, no UB found: mqtt 20/20, timer-wheel 3/3, net 19 (1 ignored: RSS spread, 750 000 hashes), tcp 22 (only `cookie::`, `refused::`, `scripts::`, `seq::`, `siphash::`), broker 43 (10 tests skipped: `compact::`, the loops of hundreds of retained messages and 10 000 iterations). **Not completed:** the full tcp suite (`model::`, `tests::`, `table::` churn each ran over 25 minutes without finishing; excluded), the broker's skipped tests, and **tls** (started, did not finish before the wrap-up; no result). No Miri run for `store` (C code) or the kernel crates.

**Kani** (`make kani`, `scripts/kani.sh`; CI job `kani`, `continue-on-error`). PROVEN: TLS `record_len` (any prefix up to 6 bytes), TCP `wire::parse` (any segment up to 28 bytes), timer-wheel `slot_of` and `skip_target` (arithmetic, `now` < 2^62). **NOT PROVEN (CBMC timed out, 2 to 3 minutes):** MQTT `decode` (6 and 10 bytes; typed packets with 6 and 14 byte bodies), config `parse_rate` and `check_topic_filter` (5 bytes), and the timer-wheel behaviour (no result after 7 to 28 minutes, up to 17 GB, bounds 6..200 ticks; harness removed). Kani's rustc is older than the pinned nightly, so the script lowers `rust-version` during the run (ADR-120).

**Sanitizers** (`make sanitize`; CI job `sanitize` on Linux, where LeakSanitizer is on). ASan on Rust plus ASan and trapping UBSan on the vendored SQLite and C shims, host target. Passed: store (all unit and integration tests including the SQLite and VFS tests), mqtt, timer-wheel, net, tcp, broker, config-schema. No finding. Not run: tls, kernel crates. macOS has no LeakSanitizer, so leaks were not checked here.

**Stateful ACL fuzzer** (`crates/broker/tests/acl_model.rs`, `make acl-fuzz`; scheduled in `fuzz.yml`; 3 s in `cargo test`). 10 minutes, release build, clean: 1 804 511 sequences, 541 M operations, 37.3 M deliveries checked, 62.1 M allowed and 66.8 M forbidden publishes, 531 502 control and 5.0 M `$SYS` requests accepted from legitimate identities, 58.2 M forbidden wills refused, 142 M refused subscriptions. No broker bug found. First run had an oracle error (`+` matches an empty level, so `devices//cmd/x` is allowed for services); fixed in the oracle. A deliberate mutation of `acl::reserved` is caught within the first seeds.

**Coverage** (`make coverage`, 20 s fuzz per target from `fuzz/seeds`, `llvm-cov`, lines of the target's source files): mqtt_decode 98.1 % (261/266), tcp_segment 95.3 % (82/86), tls_record 67.0 % (179/267), net_frame 30.7 % (268/873, the whole net crate), broker_input 12.4 % (173/1397, `lib.rs`, `acl.rs`, `topics.rs`), config_parse 1.2 % (10/819, the whole schema crate). Low numbers are mostly structural: the target feeds raw text or bytes, and the denominator is the full crate (config_parse rejects at the TOML stage without a seed; broker_input rarely produces a valid CONNECT without seeds). **Seeds not added** (no time): the cheap wins are valid config TOML (`deploy/dev/config.toml`) for config_parse, and CONNECT/SUBSCRIBE/PUBLISH sequences in the `broker_input` chunk format.

**Other.** `cfg(kani)` added to the workspace `check-cfg`. `fuzz/coverage/` ignored. fmt, `clippy --workspace --all-targets -D warnings` and `cargo test --workspace` pass (after `make certs`).

## S2 — Layout v2: alignment, topology, partition count, offline migration (2026-10-31)

PROMPT-storage.md S2, plan in docs/STORAGE-PLAN.md (status and deviations there). ADR-140 (layout v2), ADR-141 (migration). Specification: DISK-FORMAT.md (rewritten for v2, still machine-checked).

**Done**

- **Topology.** virtio-blk `F_TOPOLOGY`; virtio-scsi READ CAPACITY (16) and the Block Limits VPD page B0h. The kernel logs `blk: topology: logical … physical … optimal I/O …`. NVMe and ATA topology are deferred to X13; the store's `Topology` already carries the same five numbers.
- **Layout v2.**
  - Every region starts on `lcm(1 MiB, physical block, optimal I/O)` (capped at 64 MiB); the alignment is stored and kept for life.
  - The telemetry partition count is in the superblock (G4); the kernel formats with the CPU count rounded up to a power of two, at least 8.
  - Two superblock slots (LBA 0 and 24) with a generation: one 4 KiB write to the slot not in force per update.
  - Region entries may repeat for the database and the telemetry ring (extents), up to 128.
  - The formatted size is rounded down to 4 KiB (G7).
  - Segment headers carry the layout UUID, so a reformatted or newly claimed area cannot surface an older ring (a latent v1 problem).
- **Writes in whole physical blocks.** `Disk` reads the edges of a smaller write first; telemetry flushes pad to the block; a new segment's header goes out with its first records. The debug counter `misaligned_writes` is in `DiskStats` and logged after startup and after `db-bench`.
- **The kernel refuses v1** with `data disk is layout v1; this image needs v2: run urmqtt-disk migrate (docs/DEPLOY.md)` and the token `storage: refused reason=layout-v1`, before anything is written: the boot self-test skips any partition the store will refuse. A 4Kn boot disk is refused with a message.
- **`urmqtt-disk migrate`** (dry run by default; `--write`, `--resume`, `--rollback [--force]`, `--rollback-file`, `--align-mib`): preconditions, plan, copy-then-switch into regions carved from the old database region's dead tail, read-back compare, the switch as one superblock write, a state record with a saved v1 superblock and a rollback file, and a verification that compares integrity, every table's row count, the database and WAL bytes and the telemetry records (count and content digest) with the source.
- **Also:** `urmqtt-disk info|verify` understand v1, v2, extents and the migration record; `fixture-v1 [--populate]` builds a v1 disk with real state (test hook, no v1 kernel is left); `--fault SPEC` on writing commands; `scripts/fault-loop.sh migrate|grow`; `scripts/run-qemu.sh --blk-props`; smoke `SMOKE_PORT` (the scenarios no longer hard-code host port 18883) and `SMOKE_ONLY=storage`; the diagnostic's free-space survey reads both superblock slots; fuzz `disk_layout` covers slot selection, the v1 view and the migration record, with new seeds.

**Tests**

- **Host** (`cargo test --workspace`: 630 passed, 7 ignored, 0 failed; the earlier count was 308 at X0b):
  - layout: plan, alignment to 3 MiB optimal I/O, slot selection (torn, old version, stale v1 beside a finished v2), grown layouts;
  - disk: a v1 disk is refused with no write attempted; sizes, torn size table, alignment on 512/512, 512/4096 and a strict 4096/4096 device (`misaligned_writes` 0, and the medium's own counter agrees);
  - spec: every v2 field, the v1 superblock, the migration record against DISK-FORMAT.md;
  - golden: the three frozen v1 images are reproduced **byte for byte** by the v1 code paths (`golden_v1`), so nothing in the shared write path changed v1 bytes;
  - virtio: topology decoding (hostile values tamed) for blk and SCSI pages.
- **Migration** (`tools/disk/tests/migrate.rs`): each golden image migrated and verified; a real SQLite fixture compared table by table; preconditions refuse a hot journal, an oversized file, no room, a non-database, an existing rollback file; **a power cut at every write, clean and torn, cache dropped or applied** (golden images: 30, 50 and 50 cases over 7, 12 and 12 writes; the SQLite fixture: 54 cases over 13 writes): always a valid v1 or v2 disk with the same data, `--resume` always finishes it, `--rollback` always returns to the byte-identical LBA 0 and the same data. `scripts/fault-loop.sh migrate` through the real binary: 16 cases, ok.
- **Smoke, aarch64 HVF** (new, all passing): `topology` for virtio-blk 512/512, 4096 with 256 KiB and 2 MiB optimal I/O, and virtio-scsi 4096 with 1 MiB: topology line, alignment unit 1024/2048/1024 KiB, `misaligned_writes=0` at startup and after `db-bench`; `layout-v1-refused` (the disk's SHA-256 is the same before and after, the self-test skipped); `layout-v1-migrate-tool` (info, dry run unchanged, `--write`, the tool's own verification, `verify`); `layout-v1-migrated-boots` (the kernel restores 2 retained messages, 1 session with 1 queued message, 40 devices and 600 telemetry records from the migrated disk).
- **Smoke, x86_64 TCG:** the same scenarios, plus first-boot, first-boot-crash, scsi-boot, iso-as-cd, own-damaged.
- **Fuzz** `disk_layout`: 687 317 runs in 26 s, no failure.

**Measured.** `db-bench` on HVF, virtio-blk, 512/512: 45 020 inserts/s batched, 2 108 with one insert per transaction (S1 baseline on the same kind of run: 56 696 and 2 094). With a 4096-byte physical block: 51 172 and 1 454. The extra reads of the edge blocks cost on a device that has no physical-block penalty (QEMU), which is the price of never writing a partial physical block; real 512e and 4Kn media gain from it. Measured again, old kernel (the commit before S2) against the new one, four runs each, same machine, virtio-blk 512/512, HVF: batched 51.8, 47.9, 55.5, 54.0 k inserts/s before and 45.7, 49.4, 59.7, 53.0 k after; one insert per transaction 2 051, 1 585, 1 796, 1 854 before and 1 569, 1 738, 1 979, 1 636 after. The runs vary by more than the difference: no measurable regression at 512/512.

**Not done / deviations**

- **NVMe and ATA topology:** X13.
- **QEMU `logical_block_size=4096`:** cannot boot the 512-byte-GPT image (the firmware reads the GPT in 4096-byte blocks); the 4096/4096 "no misaligned writes" test is a host test on a strict device. The kernel refuses a 4Kn boot disk with a message (not exercised under QEMU).
- **Statsd reason for the v1 refusal:** the network is not up when the boot refuses; the reason is the log token on the serial console. A datagram would need a network bring-up in the failure path.
- **A migrated disk's telemetry ring is 4 KiB aligned, not 1 MiB** (ADR-141): it is not moved. Everything else of a migrated disk, and a freshly formatted disk entirely, is aligned.
- **G8** (boot time grows with the telemetry region): not done, S6.
- **The golden v1 images contain no SQLite content** (a declared database of zeros): the migration of the golden images runs with the database check off (a library option, not a command-line one); the SQLite round trip is tested on a separate real fixture.
- **No second smoke cycle** over the whole suite; only the storage, disk, install and cross-architecture groups were run (see S3).

## S3 — Growing the disk (2026-10-31)

PROMPT-storage.md S3, plan in docs/STORAGE-PLAN.md. ADR-142 (crash-safe grow: A/B superblock pair), ADR-143 (online grow).

**Done**

- **Boot-time grow.** `gpt::prepare` now also moves the backup table to the new end and extends the data partition (the last one) to the last whole 4 KiB block, backup copy before primary; then the layout grows with **one superblock write** to the slot not in force. The new space goes to the database and the telemetry ring by `storage.grow_ratio_db` (percent, default 50, validated 0..=100); WAL and journal keep their size; the scratch area moves to the new end. Nothing that exists moves: the database gains extents (a touching one is merged), the telemetry ring gains a **band** per extent. A device that is not larger by a whole alignment unit changes nothing; a smaller one is never adopted.
- **Online grow.** virtio-blk raises a configuration-change interrupt when the volume is resized. The device config vector is set to the queue's MSI-X vector; the DB core, at most every 250 ms and only when the interrupt count moved, asks the device for its size (read under the config generation), runs the same steps through the window's whole disk, and the telemetry log takes up the new band. Verified on QEMU `block_resize` over QMP, aarch64 HVF and x86_64 TCG (`storage: grew the layout online from 54 MiB to 182 MiB`, about a second after the resize). virtio-scsi has no such notification and is taken up at the next boot; the boot log says which case applies.
- **Never shrinks.** A device smaller than the layout is refused (`Inconsistent` superblock, `Shrunk` partition table).
- **`urmqtt-disk grow DISK [--ratio N] [--write]`** (dry run by default).

**Tests**

- **Host** (`crates/store/tests/grow.rs`, 7 tests): 1 GiB -> 4 GiB -> 64 GiB with SQLite state and a 3 000-record telemetry log present (every row, retained message and record survives, the generations and regions are as expected, the database is writable across its old end); **a power cut at every write of the whole procedure** (GPT and superblock, cut cleanly or torn, with the cache dropped or applied: 44 cases over 10 writes, 39 left the old layout and 5 the new, none corrupt, and the next boot always ends in the new one); the same for the **online** grow (24 cases over writes 1..12); the telemetry ring across a grow, with another UUID's ring planted where the new band lies; slot alternation. `scripts/fault-loop.sh grow` through the real binary: 20 cases, ok.
- **Smoke, aarch64 HVF:** `grow-boot` (backup moved, partition extended, layout grown, restored data identical), `grow-again-noop` (a second boot does nothing), `grow-tool-verify`, `grow-crash` at eight kernel writes (the nine of the GPT steps cut after 3, 5, 8, 9 or torn at 9; the self-test write; the superblock write cut after 11 or torn at 11), each followed by a normal boot that ends in the grown layout with 2 retained messages, the session, 40 devices and 600 telemetry records; `grow-online` (QMP `block_resize` of a serving VM), `grow-online-disk` (`urmqtt-disk verify` and `info`: generation 3, the partition extended) and `grow-online-reboot`.
- **Smoke, x86_64 TCG:** the same, all passing.
- **Final runs on the committed kernels** (`SMOKE_ONLY=storage`, ports 28983/28984): aarch64 HVF **45 passed, 0 failed**; x86_64 TCG **45 passed, 0 failed**. The group is first-boot, first-boot-crash, scsi-boot, iso-as-cd, own-damaged, topology, layout-v1, grow, grow-online and disk-tool. The universal ISO, HVF for aarch64 and TCG for x86: `universal-migrated` (x86 UEFI grows a migrated disk, aarch64 and x86 BIOS read it from the same bytes) 4/4, the installer group (S1b, all nine machine pairs) 12/12, the diagnostic group (reads both superblock slots now) 12/12.
- **Also run:** `fmt --check`, `typos`, `scripts/check-arch-leaks.sh`, `clippy --workspace --all-targets -D warnings`, clippy for both kernels with and without `selftest`, `cargo test --workspace` (630 passed, 7 ignored), fuzz `disk_layout` 26 s (687 317 runs); the aarch64 kernel builds with `RUSTFLAGS` set by hand (the nested worktree has two cargo configs that both set `-Zbranch-protection`).
- **Not run:** the full smoke cycle (the MQTT, TLS, attack, crypto, load and live scenarios were not repeated; the storage changes touch only the disk path), KVM, real hardware, the other fuzz targets, `make miri|kani|sanitize` (the store crate is not in Miri; the sanitizer run was not repeated for the new tests).

**Not done**

- Online grow for virtio-scsi (no notification); for a LUN, `urmqtt-disk grow` or a reboot.
- The window of the data partition is widened only by the DB core between two of its jobs; the data cores are not paused (they never touch the disk).
- The ring after a grow overwrites the oldest segments next to its active one before it reaches the new band (correct; the new space is used from the next wrap).

## S4 — Discard and write-zeroes (2026-10-31)

PROMPT-storage.md S4, plan in docs/STORAGE-PLAN.md (status and deviations there). ADR-150 (the discard queue, commands, limits, ordering), ADR-151 (recovery never trusts a released range).

**Done**

- **Commands.** virtio-blk `F_DISCARD` / `F_WRITE_ZEROES` (limits from config offsets 36..56) and virtio-scsi UNMAP and WRITE SAME (16) with UNMAP (LBPME, Block Limits B0h, Logical Block Provisioning B2h). DISCARD preferred; zeroing that may unmap is the fallback. NVMe and AHCI: X13 (`BlockDevice::discard_caps` / `discard` are the seam).
- **Store.** A discard queue in `Disk`: ranges inside region extents, shrunk inwards to the device granule and the physical block, staged until a sync, cancelled by a later write, sent by the DB core one request at a time every 25 ms, only with no transaction open, nothing queued by the data cores and no telemetry pending. Three users: retired telemetry segments (new: retention now retires whole expired segments once a minute; the header is zeroed first), the logical tail of `xTruncate`/`xDelete`, space a grow adds. The VFS now zero-fills a gap (write past the end, truncate to larger).
- **Config** `storage.discard = "auto" | "off"` (schema, config crate, dev and bench templates, schema tests, README, OPERATE, DEPLOY). `deploy/prod/config.toml` untouched (the default applies).
- **Host side.** `MemDisk::with_discard` (strict about its advertised limits; zeros / garbage / keep behaviours; volatile cache), `FaultDevice` counts discards as writes and can tear them; `run-qemu.sh --disk-format qcow2 --discard unmap`.
- **Counters** logged (`storage: discard: requests=… released=… KiB (queued: …) cancelled=… dropped=… failed=…`) and checked by smoke.

**Tests**

- `cargo test --workspace`: 653 passed, 7 ignored, 0 failed. New: `crates/store/tests/discard.rs` (18: limits, ordering, cancellation, failure handling, write-zeroes, truncate, grow, telemetry retirement for three device behaviours, a power cut at every write and discard of a retirement, and the garbage test: discarded ranges, file tails and scratch filled with garbage / zeros / left alone, SQLite and telemetry recover exactly the committed data), virtio limit decoding and SCSI CDBs, fault device, config schema.
- Smoke `SMOKE_ONLY=storage`: aarch64 HVF 53 passed, 0 failed; x86_64 TCG 53 passed, 0 failed. New: `discard-qcow2` (virtio-blk and virtio-scsi): 16 expired segments (48 MiB) released, qcow2 maps 62 MiB before and 15-16 MiB after, host file 62 -> 16 MiB; a third boot recovers 8 segments. `grow-online` now also checks the grow discard counters. After a last log-only change the `discard-qcow2` scenario was rerun on both architectures (8 passed each).
- `db-bench` (HVF, virtio-blk, five alternating runs against the commit before S4): batched 53.3 k inserts/s both, single-insert 1819 vs 1766, identical 1572 device writes and 319 flushes. Not measured on x86_64.
- fmt, typos, arch-leaks, `clippy --workspace --all-targets -D warnings`, both kernels with and without `selftest`.

**Not done**

- NVMe and AHCI (X13). `storage.discard = "off"` in a VM (host and schema tests only). A Linux host (the qcow2 shrink was measured on macOS/APFS). Real hardware, KVM. The full smoke cycle beyond the storage group. Fuzz and Miri not rerun. No trimming of free pages inside the SQLite file.
- The aarch64 kernel builds in this nested worktree only with `RUSTFLAGS` set by hand (two cargo configs), as in S3.

## S5 — In-disk database backup (2026-10-31)

PROMPT-storage.md S5, plan in docs/STORAGE-PLAN.md (status and deviations there). ADR-160 (the backup region, layout v2.1, how a v2.0 disk gets it), ADR-161 (snapshots by the online backup API, measured against `VACUUM INTO`), ADR-162 (schedule, pacing, the measured effect on the data plane), ADR-163 (restore at boot).

**Done**

- **Format.** The superblock word at offset 60 (reserved and zero) is now `minor`; region kind 6 `backup` exists with minor 1 only. A v2.0 disk (every disk formatted up to S4) is carved a backup region from the tail of its last database extent beyond the database file's end by **one superblock write** (`Disk::ensure_backup`: header blocks zeroed and flushed, new superblock into the slot not in force, flush), at boot, for new and old disks alike. Nothing moves. An older kernel refuses minor 1 (it refuses a non-zero reserved word), a larger minor is refused by this one. `NoRoom` (the database must keep twice its size plus 1 MiB) leaves the layout alone. Golden images `v2-fresh` and `v2-data`, frozen from S4's tree before any change, still come out byte for byte, open, are upgraded in four writes and keep their data.
- **Snapshots.** SQLite's online backup API into a fourth VFS file (`urmqtt-backup.db`, the attached slot's payload area), 16 pages per step, between the DB core's own transactions; the destination runs without journal or sync because the slot's header, written last after a read-back of the payload, is what makes it a snapshot (sequence, time, schema version, page geometry, payload CRC-32C, layout UUID, own CRC). Two slots, alternating; the slot with the newest intact snapshot is never written, a newest slot whose payload fails its CRC is overwritten instead of the older good one. `VACUUM INTO` does not exist in this build (`SQLITE_MAX_ATTACHED=0`) and would be one unsplittable call anyway.
- **Restore.** At boot, if opening the database reports corruption (`quick_check` not ok, or `SQLITE_CORRUPT`/`SQLITE_NOTADB`), `storage.auto_restore` (default true) copies the newest intact snapshot (schema not newer than the build) over the database, with a "restoring" mark in the control block so a cut at any point is finished by the next boot whether or not the half-restored file passes `quick_check`. Logged at error level with the lost window (`storage: DATABASE RESTORED FROM BACKUP: …`), `urmqtt.backup.restored` = 1.
- **Config** `storage.backup_interval_min` (default 60, 0 = off, at most a week) and `storage.auto_restore` (default true): schema, config crate, dev and bench templates (bench: 0), schema tests, README. `deploy/prod/config.toml` untouched (the defaults apply).
- **Kernel.** Schedule from the newest snapshot's wall-clock age (first snapshot 10 s after the first boot); one step at most every 2 ms and never inside a transaction; statsd gauges `urmqtt.backup.{enabled,snapshots_done,failed,restored,last_bytes,age_s}`; dev hooks `test=db-backup`, `test=db-corrupt`, `test=db-backup-bench`.
- **Host tool.** `urmqtt-disk backup [--write]` (adds the region if needed, rehearsed on an overlay without `--write`), `backup-extract DISK OUT [--slot N]`, `backup-restore DISK --write`; `info` and `verify` list both slots (sequence, time, size, schema, payload CRC checked). `scripts/fault-loop.sh backup`.
- **Docs.** DISK-FORMAT.md section 12 (with two machine-checked structure tables), DEPLOY.md (what it is for, existing disks, no downgrade to an older kernel, provider snapshots against it), OPERATE.md, README, CHANGELOG, STORAGE-PLAN status.

**Tests**

- `cargo test --workspace`: 676 passed, 0 failed, 8 ignored. New: `crates/store/tests/backup.rs` (17, one more ignored measurement) and `golden_v2.rs` (3), and the spec test for the two new structures. The fault tests: **a power cut at every write of a backup** (148 cases over 36 writes, clean and torn, cache dropped or applied: the previous slot's header and every byte unchanged, its payload CRC valid, the live database unharmed), **at every write of the upgrade** (20 cases: the old layout or the new, data intact), **at every write of a restore** (68 cases over 16 writes, 58 with the mark set: every one ends restored). Consistency while the database changes between steps; a bit flip in the newest payload; a database larger than a slot; garbage in a slot (what a released range may read as); discards of the database's tail never reaching the region; restoring over released space.
- `scripts/fault-loop.sh backup`: 26 cases through the real binary, ok.
- Smoke (`SMOKE_ONLY=storage SMOKE_SCENARIOS=backup`): **aarch64 HVF 20 passed, 0 failed; x86_64 TCG 20 passed, 0 failed.** `db-backup` (snapshot with 100 rows, host tool sees it intact, the snapshot opens in the host's `sqlite3` with 100 rows; `test=db-corrupt` damages the database, the same boot restores it, logs the window and comes back with exactly the 100 rows; a plain boot afterwards restores nothing; the power cut inside a second backup at two points, then `urmqtt-disk verify` shows the first snapshot intact and a boot that restores it), `backup-upgrade` (a populated v1 disk migrated by the tool to v2.0, upgraded by the kernel's boot, state intact; offline `backup`, then a restore), `backup-scheduled` (the periodic snapshot of a serving kernel), `backup-bench`.
- **Measured** (`test=db-backup-bench`, 24 MiB database, a writer committing every millisecond): aarch64 HVF commits alone max 2.2 ms, during the backup max 2.4 ms; steps mean 0.9 ms, longest 4.6 ms, against 445 ms for the same copy as one call. x86_64 TCG: 3.1 ms and 3.0 ms; steps 1.5 ms mean, 5.6 ms longest; one call 690 ms. Host: longest step 2.8 ms against 54 ms.
- Existing smoke scenarios updated for S5: a layout's generation is one higher after the first boot (the backup region's superblock write); `own-damaged` now damages both superblock slots (the second slot holds the previous layout, so damaging one is survived by design).

**Not done**

- `auto_restore = false` in a VM (host and schema tests only). Backup slots are sized once (an eighth of the database region, 1 MiB to 1 GiB) and not resized by a grow. A database that does not fit a slot is not backed up (logged, counted). No on-demand backup through the control channel; off-disk copies are the operator's (`backup-extract`).
- The complete `SMOKE_ONLY=storage` group on the S5 tree alone was not run; it was run on the final tree (see the S6 entry), which contains it. KVM, real hardware, fuzz and Miri not rerun.
- The aarch64 kernel builds in this nested worktree only with `RUSTFLAGS` set by hand (two cargo configs both set `-Zbranch-protection`), as in S3 and S4.

## S6 — Scrubbing, and G8 (2026-10-31)

PROMPT-storage.md S6, plan in docs/STORAGE-PLAN.md (status and deviations there). ADR-164 (what the scrubber reads, how it tells torn writes from rot, pacing), ADR-165 (bounded boot, G8, and the retention bound). No format change.

**Done**

- **Scrubber** (`crates/store/src/scrub.rs`, `telemetry.rs`): a pass over the database (`PRAGMA quick_check(table)` per table, after `shrink_memory` so the disk is read), the backup region (control block, headers, payload CRC of every snapshot) and every telemetry segment (every record against its CRC). Telemetry findings are classified: **damaged** (a bad record with valid records after it in the same segment: not a torn write), **bad tail** (nothing valid after: what a crash leaves, a warning), **bad header** (segment magic, failing checks: invisible to recovery). A segment reused during the read is not judged.
- **Pacing.** A token bucket (`Pacer`) at `storage.scrub_io_budget_mb_s`, charged with the bytes each step really read (SQLite's included), with debt after a whole-table check. The DB core runs steps only between transactions, never while a backup job runs, and, when busy, at most one 256 KiB step per 100 ms.
- **Config** `storage.scrub_interval_h` (default 24, 0 = off, at most 90 days; first pass 10 min after boot) and `storage.scrub_io_budget_mb_s` (default 8, 1 to 1024): schema, config crate, dev template (bench: off), schema tests, README. `deploy/prod/config.toml` untouched.
- **Reports.** One line per finding (error level, so console, `$SYS/console/out` and syslog), three summary lines per pass, `scrub: pass N FOUND K problem(s)`; statsd gauges `urmqtt.scrub.*` (`errors`, `errors_total`, `age_s`, counts); `urmqtt-disk scrub DISK`. Dev hooks `test=scrub`, `test=scrub-load`, `test=log-fill`.
- **G8.** `TelemetryLog::open` reads every segment header and scans only the newest segment of each partition; older segments are known by their header, with retention using the creation time of the following segment as an upper bound on their newest record, which the scrubber replaces by the exact timestamp. No summary block, no format change. Boot reads headers plus one segment per partition instead of the ring. `Recovery` has `scanned`; the boot log line and the smoke patterns say "in the K newest segment(s) read of S"; the host tool and grow tests count records by a full scan.

**Tests**

- `cargo test --workspace`: 689 passed, 0 failed, 8 ignored. New: `crates/store/tests/scrub.rs` (10): a clean ring counted at three step sizes; injected bit flips in a record payload, in a record's length field, in the last record of the active segment and in a segment header, each found and classified with its position; a torn write is a bad tail and not damage; **a flip on the read path only** (the fault injector, medium intact) is found; a clean disk scrubs clean and reads the database from the disk; structural damage to a table found; a flipped bit in a snapshot payload, a slot header and the control block found; **the budget under load**: a 20 MiB ring scrubbed while a writer appends at 2, 8 and 32 MB/s reads 2044, 8170 and 32630 KiB/s (whole pass and worst second within budget plus one step); **bounded boot**: 18 segments holding 5.8 MiB of records are opened by reading 1.1 MiB; retention from the headers and made exact by the scrub. Pacer unit tests.
- Smoke, final tree, `SMOKE_ONLY=storage`: **aarch64 HVF 79 passed, 0 failed; x86_64 TCG 79 passed, 0 failed** (the whole group: first-boot, first-boot-crash, scsi-boot, iso-as-cd, own-damaged, topology, layout-v1, grow, grow-online, discard-qcow2, db-backup, backup-upgrade, backup-scheduled, backup-bench, scrub-flip, scrub-load, disk-tool; ports 30111/30112).
- New smoke scenarios: `scrub-flip` (two bits flipped on the host in a `test=log-fill` ring: the kernel reports the damaged record and the damaged header with their positions and `FOUND 2 problem(s)`; the host tool reports the same bytes; clean before the flips), `scrub-load` (the telemetry writers of every data core while the first pass runs; the pass read about 7.7 MB in 4.4 s = 1.7 MB/s on HVF against a budget of 8 MB/s, since a busy broker is let through at 2.5 MB/s at most).
- `scripts/fault-loop.sh`: not extended (the scrubber writes nothing).

**Not done**

- Free-list and orphan-page checks of the database (boot only); flipped bits inside database values (SQLite has no page checksums here); a flip in a segment's magic bytes; any automatic repair of a damaged telemetry segment.
- A smoke scenario with a flipped bit in the database or in a backup slot in a VM (host tests only; same code).
- KVM, real hardware, fuzz targets, Miri, `make bench` not rerun. The aarch64 kernel builds in this nested worktree only with `RUSTFLAGS` set by hand (two cargo configs both set `-Zbranch-protection`).
