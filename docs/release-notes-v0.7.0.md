## urMQTT v0.7.0 (pre-release)

A broker that is its own operating system: a Rust unikernel for VMs, serving MQTT 3.1.1 and MQTT 5.0 over TLS 1.3
with mutual TLS. A small release, cut short on purpose: the **export bridge** to an upstream MQTT broker (NEXT-8,
ADR-430 to ADR-434), **log shipping over TLS that works on its own** and no longer loses the first lines of a boot
(finding F-B2-1 of the first VPS run of v0.6.0; ADR-400 to ADR-402), the dependency updates of December 2026 with
**RUSTSEC-2026-0620** kept out of every image and host tool (ADR-395 to ADR-397), and a fix to the IPv6 parser found by
the scheduled fuzzing (ADR-390). The configuration format goes from 23 to 24 (`[bridge]` only); no store schema change.

Signed with the release key `721316B961DCB94B` (`minisign.pub` at the tag), as v0.4.2 to v0.6.0 were.

**Tested less than v0.6.0.** At the owner's request this release was integrated with reduced local testing: each of
the four changes ran its own host tests, smoke group and fuzz target on its branch; the merged tree ran `cargo fmt`,
both release kernels, clippy and the host tests of the crates the changes touch (608 passed), then GitHub CI. The full
smoke suites, Miri, `make repro` and the builder tests were not run locally on the merged tree. Nothing ran on a VPS or
on physical hardware.

**The assets**

The release kernel and images with an empty configuration; configure them with the builder page
(https://aldo.tech/en/products/urmqtt-builder/, in your browser, keys never leave it) or `urmqtt-config pack
--iso/--image` (docs/FIRST-HOUR.md walks through it).

| File | What |
|---|---|
| `urmqtt-v0.7.0.elf` | the release kernel for aarch64 (no certificate or key in it) |
| `urmqtt-v0.7.0.iso` | the universal ISO (aarch64 UEFI, x86_64 UEFI and BIOS) with the empty configuration: byte for byte the template |
| `urmqtt-v0.7.0.img` | its raw disk image; `urmqtt-config pack --image` configures it |
| `urmqtt-template-v0.7.0-universal.iso` | the same ISO under the template name the builder page and the mirror use |
| `urmqtt-v0.7.0.cdx.json` | the CycloneDX SBOM |
| `SHA256SUMS`, `SHA256SUMS.minisig` | the checksums and their signature with the release key; trusted comment `urMQTT v0.7.0 release <commit>` |

**New**

- **Export bridge** (NEXT-8, ADR-430 to ADR-434): with `bridge.upstream` set, messages that clients publish on the
  topics of `bridge.topics` are forwarded to one upstream broker over TLS 1.3 as MQTT 3.1.1, QoS 0 or 1, with a
  client id, an optional user name and password (from a file) and an optional client certificate (mutual TLS; the
  outbound TLS client can now present one). Export only: nothing is subscribed upstream. The queue is bounded in
  messages and bytes with a counted drop policy (`drop_oldest` by default), reconnects back off from 1 s to 5
  minutes, an optional topic prefix and loop guards. Counters under `$SYS/broker/bridge/` and as Prometheus series
  `urmqtt_bridge_*`. Off by default (configuration format 24). The upstream is an IPv4 literal; the builder page does
  not offer the section yet (use `urmqtt-config pack`).

**Fixed**

- **Log shipping over TLS without `syslog_udp` shipped nothing** (F-B2-1, found on a Contabo KVM VPS on 2026-11-11):
  the record ring was on only for the UDP collector. It is on for either now (ADR-400).
- **Both log collectors lost the first lines of a boot**: the ring kept 128 records and a boot logs more before the
  network is up. It keeps 512, each collector reads it with its own cursor, at most 64 records a pass, and a loss is
  said in the log (ADR-401). Verified under QEMU (aarch64 and x86_64), not on a VPS.
- **IPv6**: the parser refused the MLDv1 reports the broker itself sends from `::` while its link-local address is
  tentative (RFC 3590); no effect on a running broker beyond one statistic (ADR-390). Found by the `ipv6_nd` fuzz
  target, which had made the scheduled fuzz job fail since early December.

**Security**

- RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3, wrong results in its AVX-512 IFMA backend): no released image was
  affected (the kernel never enables AVX). From this release the faulty code is not compiled into x86_64 images or
  host tools at all, and the build checks it (ADR-396). Host tools of earlier versions built with a nightly compiler
  and run on an x86_64 CPU with AVX-512 IFMA used that backend to verify signatures; upstream's stated worst case is a
  valid signature refused. Rebuild the tools from this release.

**Changed**

- Dependencies: `ecdsa` 0.17.1 and `serde` 1.0.230 replace yanked versions; `rustls` 0.23.48, `sha2` 0.11.3,
  `x509-cert` 0.3.1, `toml` 1.2.0, `cc` 1.13.0, `rcgen` 0.14.11 (ADR-395). The major crypto updates (D-17) are not
  taken.
- `make build ARCH=x86_64` fails if the image contains an AVX-512 IFMA instruction (`scripts/check-no-ifma.sh`).
- CI tools and actions updated, pinned by commit.

**Upgrading from v0.6.0**

Nothing to do: the configuration and the data disk of v0.6.0 are read as they are (no store migration). A
configuration with `[bridge]` needs a v0.7.0 template; older templates refuse it with "use a newer release".

**Limits, stated plainly**

- Alpha: fit for trials and pilots whose operator reads docs/KNOWN-ISSUES.md, not for unattended production.
- The bridge has not run against a real upstream outside the smoke rig (Mosquitto on the same laptop), and no part of
  this release ran on a VPS or on hardware.
- The other fixes found by the VPS run of v0.6.0 (IPv6 unreachable on a provider whose router never asks for the
  guest's address, an IPv6 `allow_from` entry limited to 18 characters, no virtio-net receive interrupt through the
  GICv3 ITS on an ARM KVM host) are not in this release.
- No independent audit. The 8 open low findings of the v0.6.0 review stay open.
