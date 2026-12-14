# v0.7.0 notes: NEXT-8, an export bridge to an upstream broker (ADR-430 to ADR-434)

For the release step: the changelog is built from this file. Branch `v070/next8-bridge`, based on `main` at
`73443df`. "v0.7.0" is a working name.

## What changed for operators

- **The broker can forward messages to one upstream MQTT broker.** With `bridge.upstream` set, messages its clients
  publish on the topics of `bridge.topics` go to that broker over TLS 1.3 as MQTT 3.1.1 PUBLISH packets, on a
  connection the broker opens itself (core 0, the outbound client of v0.6.0). Off by default.
- **Export only.** The bridge subscribes to nothing upstream; no message comes from the upstream into this broker.
  Of what the upstream sends, only CONNACK, PUBACK and PINGRESP are accepted; anything else ends the connection.
- **Credentials:** an MQTT client id, optionally a user name and a password (from a file, not from the TOML), and
  optionally a client certificate with its ECDSA P-256 key (mutual TLS). The outbound TLS client learned to present a
  client certificate for this (`TlsClient::verifying_with_cert`, `TlsLink::with_client_cert`). The upstream's
  certificate is verified against `bridge.ca` and nothing else before any credential is sent.
- **QoS 0 and 1 upstream.** A message published at QoS 1 or 2 goes up at QoS 1 and waits for the PUBACK (at most 32
  unacknowledged); with `bridge.qos = 0` everything goes at QoS 0. After a reconnect, unacknowledged messages go
  again with DUP.
- **A queue bounded in messages and in bytes** (`bridge.queue_messages`, `bridge.queue_kb`) with a counted drop
  policy (`bridge.queue_full = "drop_oldest"` by default, or `"drop_newest"`). A stalled or absent upstream costs
  the queue, as much again in transit between the cores, and 64 KiB of link buffers; publishers are never slowed
  down for the bridge.
- **Reconnect with back-off:** 1 s doubling to 5 minutes with jitter, reset after a connection that lasted 10 s
  (the policy of log shipping). A silent upstream is cut after two keep-alive intervals, an unanswered CONNECT
  after 10 s, an unanswered PUBLISH after `max(2 × keepalive, 20 s)`.
- **An optional topic prefix** (`bridge.prefix`), and **loop guards**: a topic that already carries the prefix is
  not exported, the identities in `bridge.ignore_from` are not exported, the upstream may not be the broker's own
  static address, `$`-topics are never exported.
- **Counters** under `$SYS/broker/bridge/` (24 topics), in the info query (`"bridge":{…}`), in `status`, and as
  Prometheus series `urmqtt_bridge_*` (19 families; the drop reasons are a closed `reason` label).
- `urmqtt-config pack`, `show` and `verify` print an `outbound:` line with what is exported and where to. The
  password and the client key are never shown.
- Console lines `bridge: …` (OPERATE.md lists them).

## Decisions (the ADRs have the reasons)

| ADR | Decision |
|---|---|
| ADR-430 | The outbound TLS client can present a client certificate: ECDSA P-256 only; the key must be the certificate's (checked when the client is made, and by `urmqtt-config` at pack time); sent only to a verified server; no resumption. |
| ADR-431 | One upstream, MQTT 3.1.1, a clean session, export only. New sans-IO crate `urmqtt-bridge`; a tap in the broker at `route`; core 0 owns the connection, worker shards hand messages over through the mesh. What the upstream may send; QoS mapping; delivery semantics; RETAIN upstream = whether this broker retained the message; MQTT 5.0 properties are not forwarded; an expired message is dropped; the deadlines; a configuration the kernel cannot use turns the bridge off with an error line, the broker serves. |
| ADR-432 | The `[bridge]` section, **configuration format 24**; the password from a file; `pack`/`show`/`verify` say what leaves; the builder page does not offer the section. |
| ADR-433 | The queue: two bounds, the drop policy, the bound on messages between cores, what a stalled upstream costs in all. No back-pressure on publishers, no queue on disk. |
| ADR-434 | The loop guards; the counters and metric names; the log lines; the list of what NEXT-8 does not do; the threat model. |

Decisions taken without the owner (defaults, each recorded in the ADRs):

- MQTT 3.1.1 towards the upstream, not 5.0. QoS 2 is sent as QoS 1.
- A clean session (the bridge keeps its own queue and subscribes to nothing).
- `drop_oldest` is the default policy (telemetry wants the newest data after an outage).
- The queue is memory only; a reboot loses it. No store schema.
- A bridge configuration the kernel cannot use does not stop the broker (the rule of log shipping, ADR-318); it is
  an error line and `$SYS/broker/bridge/enabled` is `false`.
- The password is not encrypted in the image (like the server key: as secret as the image).
- The builder page does not offer `[bridge]`.
- No statsd series for the bridge.
- `urmqtt-bridge` was not added to the Miri and Kani crate lists (it has no `unsafe`; its property test and fuzz
  target cover the parser).

## Configuration

New section `[bridge]`, **configuration format 24** (tags 470 to 485, all `since 24`). Unset, nothing is written
and the blob keeps its version; with `bridge.upstream` set the blob needs format 24, so a v0.6.0 kernel refuses
the image by its version.

| Key | Default | Range |
|---|---|---|
| `bridge.upstream` | `""` (off) | `"a.b.c.d:port"`, a unicast IPv4 address, not the broker's own static address |
| `bridge.name` | `""` (the address, as an IP SAN) | a DNS name, at most 253 bytes |
| `bridge.ca` | none | 1 to 8 PEM files; required |
| `bridge.cert`, `bridge.key` | none | a PEM chain and its ECDSA P-256 key; together or not at all |
| `bridge.client_id` | none | 1 to 64 bytes of `[A-Za-z0-9-_.:]`; required |
| `bridge.username` | `""` | at most 256 bytes, no control characters |
| `bridge.password_file` | none | a file of 1 to 1024 bytes (one trailing line end stripped); needs a user name |
| `bridge.topics` | none | 1 to 16 topic filters, none starting with `$`; required |
| `bridge.prefix` | `""` | at most 128 bytes; no `+`, `#`, NUL; not starting with `$` |
| `bridge.qos` | 1 | 0 or 1 |
| `bridge.queue_messages` | 1024 | 64 to 65536 |
| `bridge.queue_kb` | 1024 | 64 to 65536, at most an eighth of `memory.kernel_heap_mb` |
| `bridge.queue_full` | `"drop_oldest"` | or `"drop_newest"` |
| `bridge.keepalive_s` | 60 | 5 to 3600 |
| `bridge.ignore_from` | `[]` | at most 8 exact identities |

Any `[bridge]` key without `bridge.upstream` is refused ("only allowed with bridge.upstream").

**Store schema:** unchanged (7). The bridge stores nothing.

### Every place the configuration format number appears (for the merge)

This branch took **24**, the next after `main`'s 23. If another v0.7.0 item also takes 24, one of them must move;
these are the places:

- `crates/cfg/src/blob.rs`: `FORMAT_VERSION = 24` and the doc comment's list of formats.
- `crates/cfg/src/build.rs`: the doc comment of the version rule.
- `crates/cfg/src/fields.rs`: 16 fields `since 24` (tags `BR_UPSTREAM` 470 to `BR_IGNORE_FROM` 485) and their help
  texts ("Format 24.").
- `crates/cfg/src/check.rs`: the `bridge` check (no literal 24, but it belongs to the format).
- `crates/cfg/src/tests.rs`: `bridge_keys_need_format_24` and the version expectations.
- `crates/config/src/lib.rs` (doc of `Bridge`: "every blob before format 24") and `crates/config/src/store.rs`
  (the test's doc comment).
- `crates/config-schema/src/pack.rs` (doc of `build_bridge`), `src/bridge_tests.rs`, `src/plain_tests.rs` (line
  443) and `src/tls_off_tests.rs` (line 79): expectations of the tree's version.
- `tools/config/tests/cli.rs`: the doc comment and the test `the_bridge_packs_into_format_24_and_is_shown`; the
  template matrix (`("format 23", 23)` is now an earlier release, `("[bridge]", …, 24)` is new).
- `tools/builder/test/bridge.test.mjs`: "the sixteen keys of format 24".
- `docs/DECISIONS.md` ADR-432, `docs/OPERATE.md` ("This needs configuration format 24"), this file.
- Not changed here and to be done by the release step: `docs/RELEASE.md` line 199 still names 23 as the current
  format; `README.md`'s configuration table has no `[bridge]` rows (README is a shared file, text proposed below).
- Read from `blob.rs` at build time, nothing to edit: `tools/builder/build.sh`, `tools/builder/web/bundle.mjs`,
  `tools/builder/test/helpers.mjs`, the kernel's build note.

## New and changed code

- `crates/bridge` (`urmqtt-bridge`, new; `no_std`, `forbid(unsafe_code)`): `queue.rs` (the bounded queue),
  `client.rs` (the MQTT 3.1.1 client: CONNECT, PUBLISH, PUBACK tracking, keep-alive, deadlines, the reader of
  upstream input), `tests.rs`.
- `crates/tls`: `client.rs` (`verifying_with_cert`), `provider/sign.rs` (`EcdsaP256::public_sec1`).
- `crates/cfg`, `crates/config`, `crates/config-schema`, `tools/config`: the section, its checks, the packer
  (files, the key/certificate pair check), `show`.
- `crates/broker`: the tap (`BridgeTap`, `tap_bridge`, `drain_bridge`, `take_bridge_stats`), `sys.rs`
  (`BridgeSys`, the topics, the info object, the status line), `metrics.rs` (the rules).
- `crates/kernel`: `bridge.rs` (new), `outbound.rs` (`TlsLink::with_client_cert`, `drained`, `abort`),
  `dataplane.rs` (`CoreMsg::Bridge`), `mqtt_service.rs`, `netproto.rs`, `sys.rs`.
- `tools/builder/web/src/core.js`: `HIDDEN_SECTIONS` (the form skips `[bridge]`).
- `fuzz/fuzz_targets/bridge_upstream.rs`, 13 seeds in `fuzz/seeds/bridge_upstream/`.
- `scripts/bridge-scenarios.py` (the smoke driver: runs Mosquitto as the upstream and the clients),
  `scripts/smoke.sh` (group `bridge`, `SMOKE_ONLY=bridge`; ports `SMOKE_PORT+6` for the upstream, or
  `SMOKE_BRIDGE_PORT`, and `SMOKE_PORT+7` for the metrics endpoint, or `SMOKE_BRIDGE_METRICS_PORT`).
- `.github/workflows/ci.yml`: a `bridge` entry in the smoke matrix and a step that installs the `mosquitto`
  package for it. **Not run**: this branch was not pushed (only the CI step pushes). Ubuntu 24.04 ships
  Mosquitto 2.0.x; the scenarios were run with 2.1.2 only.
- Documentation: DECISIONS.md (ADR-430 to ADR-434), SECURITY.md (assets, trust boundary, attack surface, STRIDE
  row, the section "The export bridge", residual risks), AUDIT.md (§1 growth of the trusted base, §2 three rows,
  §6 two rows, §6b two rows), OPERATE.md ("Export bridge to an upstream broker"), DEPLOY.md (egress rule,
  operating), ARCHITECTURE.md, `docs/audit/inventory.md` (regenerated).

## Tests run (2026-12-14, one Apple-silicon Mac, macOS; QEMU 10 with HVF for aarch64, TCG for x86_64)

| Command | Result |
|---|---|
| `cargo test --locked -p urmqtt-bridge -p urmqtt-broker -p urmqtt-tls -p urmqtt-cfg -p urmqtt-config -p urmqtt-config-schema -p urmqtt-config-tool` (host, aarch64-apple-darwin) | 647 passed, 0 failed, 11 ignored (the ignored ones are `urmqtt-tls`'s timing tests of `make ct`). Per crate: bridge 23, broker 220, tls 78, cfg 82, config 28, config-schema 164, config tool 52. Of them for this item: the `urmqtt-bridge` tests (queue, client, fault table of 26 inputs, property test), 8 broker tests with `bridge` in the name, `outbound_client.rs` 8 (4 of them with a client certificate), `bridge_tests` in config-schema, the CLI test `the_bridge_packs_into_format_24_and_is_shown` |
| `node --test tools/builder/test/*.test.mjs` (`make builder-test`, wasm module rebuilt) | 172 tests: 169 passed, 2 skipped, 1 failed. The failure is `simple.test.mjs` "the build ends in a result card": it needs the emulator runtime (`#ub-emulator` exists only with `tools/builder/build.sh --emulator`, which downloads qemu-wasm; not built here). Not related to this branch. `bridge.test.mjs` and `page.test.mjs` failed in the first run (the page test did not know the section is hidden; the import test expected another key order) and were fixed: 16 passed, 2 skipped, 0 failed when run again |
| `SMOKE_ONLY=bridge SMOKE_PORT=31320 scripts/smoke.sh --accels hvf` (aarch64, HVF) | 2 passed (`bridge-main`, `bridge-refused`), 8 scenarios ok. Stalled upstream: 4000 KiB offered in 4000 messages, 3942 dropped, 58 queued (64 438 bytes, 32 in flight), heap +65 KiB right after the flood, +41 KiB once settled, 1 timeout, 32 resent after the reconnect |
| `SMOKE_ONLY=bridge SMOKE_PORT=31320 scripts/smoke.sh --arch x86_64 --accels tcg` (x86_64, TCG) | 2 passed, 8 scenarios ok. Stalled upstream: 4000 KiB offered, 3942 dropped, 58 queued (64 438 bytes, 32 in flight), heap +98 KiB right after the flood, +67 KiB once settled, 1 timeout, 32 resent |
| `make build` and `make build ARCH=x86_64` | both kernels build (aarch64 4 652 728 bytes, x86_64 4 830 448 bytes) |
| `make clippy-kernel` (aarch64) and `make check-x86` (x86_64): the kernel with default features, `virtio-all`, `--no-default-features`, `selftest`, and `urmqtt-dbworker` | clean with `-D warnings` |
| `cargo clippy --locked --all-targets -- -D warnings` for the seven host crates above | clean |
| `cargo fmt --all --check`, `cd fuzz && cargo fmt --check`, `typos` on the touched files | clean |
| `make fuzz T=bridge_upstream FUZZ_TIME=300` (one job, 13 seeds, macOS arm64) | 2 555 559 runs in 301 s, no crash, no failed assertion; cov 813, ft 5680, corpus 1193 inputs (334 KiB, not committed) |

How the smoke group got to pass (for the reviewer): the first complete run of this item failed
`bridge-stalled-upstream-bounded` on HVF with an info query that was never answered. That was the console's
rate limit (`crates/kernel/src/sys.rs`: a burst of 5, then one query every 2 s; a query past it gets no answer
and no log line), not the bridge: a scratch run of 160 queries against an image **without** `[bridge]` lost one
in four the same way. The scenarios now keep to one info query every 2.2 s. Then x86_64 under TCG failed the
same scenario with only 1777 of the 4000 flood messages reaching the broker: `mosquitto_pub -l` (Mosquitto
2.1.2) closed its connection at the end of its input before everything it had read went out, and still exited
with 0. The flood now comes from the script's own QoS 1 client, which returns only when every PUBACK arrived,
so "4000 offered" is a fact the broker acknowledged. The heap bound of the scenario was tightened from 2 MiB to
the 1 MiB the ADR and SECURITY.md state.

Observed, not changed (it is not this item's code): an info query over the console's rate limit is silently not
answered; `limited` is counted but never shown. Proposed for KNOWN-ISSUES: "a `$SYS/query/info` beyond 5 in a
burst or one per 2 s gets no reply and no log line".

## Not done, not verified

- **Not run on a KVM VPS and not on hardware.** Everything here ran under QEMU on one Apple-silicon Mac: aarch64
  under HVF, x86_64 under TCG. No cloud, no VPS, as the task required.
- **One upstream broker only: Mosquitto 2.1.2** on the host's loopback. Not tested against EMQX, HiveMQ, AWS IoT
  Core, Azure, or another urMQTT; not tested over a real network (loss, delay, a NAT that drops idle flows).
- **The CI job is untested** (the branch was not pushed): the `bridge` matrix entry and the `mosquitto` package
  step. Ubuntu 24.04's Mosquitto is 2.0.x; the scenarios ran with 2.1.2.
- **The cost of the bridge on core 0 is not measured** (TLS encryption and the queue run where frame steering
  runs). No throughput figure for the bridge exists; the smoke floods are a bound check, not a benchmark.
- **The resend with DUP after a reconnect is host-tested only** (`urmqtt-bridge` tests); no smoke scenario
  breaks a connection between a PUBLISH and its PUBACK and checks the duplicate upstream. The stalled-upstream
  scenario reports how many messages were resent, but asserts nothing about them.
- **The client-certificate path of the TLS client is not fuzzed**: the target `tls_client` runs without a client
  certificate. Host tests and the smoke group cover it.
- **The heap check is one traffic shape**: one publisher, 4000 messages of 1 KiB at QoS 1, a queue of 64
  messages / 64 KiB. It shows the bounds hold there; it is not a worst case over message sizes and core counts.
- **`bridge.queue_full = "drop_newest"`, `bridge.qos = 0`, a bridge without a prefix, without a client
  certificate, or without a password are host-tested only**; the smoke configuration uses `drop_oldest`, QoS 1, a
  prefix, a certificate and a password together.
- **Message expiry while queued** is host-tested only.
- **Not built** (ADR-434): import (subscriptions upstream), a DNS name for the upstream (NEXT-10), IPv6 upstream,
  more than one upstream, MQTT 5.0 or QoS 2 towards the upstream, a queue that survives a reboot, statsd series,
  the `[bridge]` section on the builder page, changing the credential without a new image, TLS session
  resumption towards the upstream.
- **With DHCP the broker cannot check that the upstream is not itself** (only a static address is compared).
- `urmqtt-bridge` is not in the Miri or Kani crate lists.
- `make check` as a whole, `cargo test --workspace`, `make ct`, `make repro`, Miri and Kani were **not run**; the
  checks listed above were run for the crates this branch touches.
- The builder's `simple.test.mjs` "the build ends in a result card" needs the emulator runtime and was not run
  green here (see the table); the other builder tests pass.
- This item was built in two sessions (the first was cut off by a usage limit). Nothing committed in the first was
  thrown away; the second committed the kernel part, the fuzz target, the smoke group and the documents, fixed
  the smoke driver (query rate, flood client, heap bound) and the two builder tests, and ran every check above
  again on the final code.
- Shared files were not edited (CHANGELOG.md, README.md, docs/ROADMAP.md, docs/KNOWN-ISSUES.md, docs/PROGRESS.md,
  TODO.md, docs/RELEASE.md). The text below is proposed for them.

## Proposed text for the shared files

### CHANGELOG.md, under "Added"

- **Export bridge to an upstream MQTT broker** (ROADMAP NEXT-8, ADR-430 to ADR-434), off by default. With
  `bridge.upstream` set, the broker forwards the messages its clients publish on `bridge.topics` to one upstream
  broker: MQTT 3.1.1 over TLS 1.3 on a connection the broker opens itself, with a client id, optionally a user name
  and a password (from a file) and optionally a client certificate (mutual TLS; the outbound TLS client can now
  present one). QoS 0 and 1 upstream (QoS 2 is sent as 1), an optional topic prefix, a queue bounded in messages
  and in bytes with a counted drop policy (`drop_oldest` or `drop_newest`), reconnect with back-off (1 s to 5
  minutes), deadlines for a silent upstream, loop guards (the prefix, `bridge.ignore_from`, never `$`-topics).
  **Export only:** nothing is subscribed upstream, and anything the upstream sends beyond CONNACK, PUBACK and
  PINGRESP ends the connection. Counters under `$SYS/broker/bridge/`, in the info query and as
  `urmqtt_bridge_*` Prometheus series. New section `[bridge]`, **configuration format 24**; `urmqtt-config pack`,
  `show` and `verify` print what the image exports and where to. New crate `urmqtt-bridge`, fuzz target
  `bridge_upstream`, smoke group `bridge` (a Mosquitto upstream on the host). Limits: QoS 1 is at least once only
  while the broker runs (the queue is memory); the upstream is an IPv4 address (no DNS); the builder page does not
  offer the section; tested under QEMU against Mosquitto 2.1.2 only, not on a VPS.

### docs/KNOWN-ISSUES.md

Replace the row "No bridging, no webhooks; the only outbound connection is log shipping over TLS" with:

| **Bridging is export only, to one upstream; no webhooks.** With `bridge.upstream` (off unless configured; ADR-430 to ADR-434) the broker publishes the messages on `bridge.topics` to one upstream MQTT broker (MQTT 3.1.1 over TLS 1.3). It does not subscribe upstream. The upstream is an IPv4 literal. The queue is memory: a reboot loses what waited, and a full queue drops messages (counted). QoS 1 may deliver a message twice after a reconnect; QoS 2 is sent as QoS 1; MQTT 5.0 properties are not forwarded. The builder page does not offer the section. The other outbound connection is log shipping over TLS (`observability.log_tls`). | No import, no second upstream, no DNS name, no durable queue, no webhooks. Tested under QEMU against Mosquitto 2.1.2 only. | Use `urmqtt-config pack`; give the upstream a fixed address; size `bridge.queue_kb` for the outage you accept and watch `$SYS/broker/bridge/messages/dropped/#`; a consumer that needs exactly-once must deduplicate. |

And under "Not proven yet": **The export bridge has not run on a VPS or against a broker other than Mosquitto
2.1.2**, and its cost on core 0 is not measured.

### docs/ROADMAP.md, NEXT-8 status line

**NEXT-8. Export bridge.** M (after NEXT-7). **Done (v0.7.0, ADR-430 to ADR-434; built, off unless an image
configures an upstream):** one upstream, MQTT 3.1.1 over TLS 1.3 with a client certificate and/or a user name and
password, QoS 0 and 1, a queue bounded in messages and bytes with a counted drop policy, reconnect with back-off,
a topic prefix, loop guards, `$SYS/broker/bridge/` and `urmqtt_bridge_*`, configuration format 24, fuzz
`bridge_upstream`, smoke group `bridge` (Mosquitto on the host; aarch64 HVF, x86_64 TCG). Left out (ADR-434):
import, DNS names (NEXT-10), IPv6, several upstreams, MQTT 5.0 and QoS 2 upstream, a durable queue, the builder
page. Not run on a VPS.

Also NEXT-7's line: "the export bridge (NEXT-8) and DNS (NEXT-10) are not started" becomes "DNS (NEXT-10) is not
started".

### README.md, configuration table

| `bridge.upstream`, `bridge.name`, `bridge.ca`, `bridge.cert`, `bridge.key`, `bridge.client_id`, `bridge.username`, `bridge.password_file`, `bridge.topics`, `bridge.prefix`, `bridge.qos`, `bridge.queue_messages`, `bridge.queue_kb`, `bridge.queue_full`, `bridge.keepalive_s`, `bridge.ignore_from` | off unless `upstream = "a.b.c.d:port"` | The export bridge (format 24): forwards the messages on `bridge.topics` to one upstream MQTT broker over TLS 1.3. Export only. OPERATE.md "Export bridge to an upstream broker". |

### docs/RELEASE.md

Line 199 names configuration format 23 as the current one; with this branch it is 24.
