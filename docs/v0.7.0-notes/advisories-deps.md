# advisories-deps: the scheduled advisory check, the Dependabot updates, and an assessment of D-17

Branch `v070/advisories-deps`, base `main` at 73443df. ADR-395, ADR-396, ADR-397 (ADR-398 and ADR-399 were
allotted and are not used). No configuration key, no configuration format number, no store schema number.

## What was wrong

The task said: `serde_derive` 1.0.229 in `fuzz/Cargo.lock` is yanked. The job's log said more. The scheduled
"Advisories" workflow had failed every day since 2026-11-30, for two unrelated reasons, in **both** lockfiles it
reads (`Cargo.lock` and `fuzz/Cargo.lock`):

1. **A vulnerability, RUSTSEC-2026-0620**, against `curve25519-dalek` 4.1.3 (wrong results in its AVX-512 IFMA
   backend). In the database since 2026-11-29; this is what turned the job red on 2026-11-30 and opened issue 21.
   Its only fix is 5.1.0, a major migration (ROADMAP D-17).
2. **Four yanked versions** (from about 2026-12-09): `serde`, `serde_core`, `serde_derive` 1.0.229 and `ecdsa`
   0.17.0. `ecdsa` 0.17.0 was yanked for a P-521 fault; urMQTT uses P-256 only.

Updating the yanked crates alone would have left the job red.

## What changed

**Lockfiles (ADR-395).** `Cargo.lock`, `fuzz/Cargo.lock`, `examples/edition/Cargo.lock`:

| Crate | From | To | Why | Linked into a kernel |
|---|---|---|---|---|
| `serde`, `serde_core`, `serde_derive` | 1.0.229 | 1.0.230 | yanked | no (host tools, build time) |
| `ecdsa` | 0.17.0 | 0.17.1 | yanked | yes |
| `sha2` | 0.11.1 | 0.11.3 | PR 22 | yes |
| `rustls` (and the five `=` pins) | 0.23.46 | 0.23.48 | PR 22 | yes |
| `x509-cert` | 0.3.0 | 0.3.1 | PR 22 | yes |
| `toml`, `toml_writer` | 1.1.8, 1.1.3 | 1.2.0, 1.2.0 | PR 22 | no |
| `cc`, `find-msvc-tools` | 1.11.0, 0.1.15 | 1.13.0, 0.1.17 | PR 22 | build time |
| `rcgen` | 0.14.10 | 0.14.11 | PR 22 | no (test tools) |
| `zeroize` | 1.9.1 | **not taken** (PR 22 wanted 1.9.2) | see below | yes |

The versions are the ones pull request 22 names, set with `cargo update --precise`, not the newest of the day
(`cc` 1.14.0, `rcgen` 0.14.12 and `find-msvc-tools` 0.1.18 were out and were not taken). Every `+checksum` line
of pull request 22 is in `Cargo.lock`, except `zeroize`'s. `fuzz/Cargo.lock`: every package it shares with the
workspace's lockfile is at the same version. `examples/edition/Cargo.lock`: refreshed from the workspace's the
way SUPPLY-CHAIN.md says; `scripts/check-lock-subset.py` passes (115 packages).

**`zeroize` 1.9.2 not taken.** 1.9.1 is covered by an imported audit (Mozilla); nobody we import covers 1.9.2
and its delta changes how memory is wiped. Taking it would have made an audited kernel-linked crate an exemption
(53 to 54). It waits for an imported audit or the owner's review of `cargo vet diff zeroize 1.9.1 1.9.2`
(9 files, +248/-98). Pull request 22 therefore cannot be merged as it is; this branch replaces it.

**cargo-vet.** Twelve exemption entries moved to the new version (`supply-chain/config.toml`), none added, no
audit recorded (`cargo vet certify` was not run), `imports.lock` untouched. `cargo vet --locked`: 39 fully
audited, 140 exempted, as before. Side effect to know: the `cc` exemption moved from 1.10.0 to 1.13.0, so the
owner's delta audit 1.10.0 to 1.11.0 in `audits.toml` is no longer used. `docs/audit/vet-exemptions.md` and
`docs/audit/inventory.md` are regenerated.

**Actions (pull request 19).** The eight updates, pinned by full commit SHA; the diff of `.github/` equals the
pull request's line for line (plus one new lint step of this item). Each of the six SHAs was compared with the
commit its tag names in the action's repository (`gh api .../git/ref/tags/...`): all match.

| Action | From | To |
|---|---|---|
| `EmbarkStudios/cargo-deny-action` | 2.1.1 | 2.1.3 (cargo-deny 0.22.0) |
| `crate-ci/typos` | 1.52.0 | 1.52.2 |
| `taiki-e/install-action` | 2.90.1 | 2.90.8 |
| `github/codeql-action` (`init`, `analyze`, `upload-sarif`) | 4.39.3 | 4.39.4 |
| `softprops/action-gh-release` | 3.0.3 | 3.0.4 |
| `ossf/scorecard-action` | 2.5.0 | 2.6.0 |

**RUSTSEC-2026-0620 (ADR-396, ADR-397).** Triage, in short (the record is SUPPLY-CHAIN.md section 4.1):

- No image was affected. On aarch64 the faulty backend is not built. On x86_64 it **was in the image** (277 IFMA
  instructions in a kernel built from `main`) and could not run, because the kernel's sealed CPU dispatch refuses
  every AVX name.
- The host tools (`urmqtt-config`, `urmqtt-disk`, `urmqtt-control`), built with the pinned nightly, did select
  the backend on an x86_64 CPU with AVX-512 IFMA. They verify signatures under keys the operator configured;
  upstream's stated worst case is a valid signature refused.

What the branch does about it:

- `.cargo/config.toml`: `--cfg curve25519_dalek_backend="serial"` on every x86_64 target (the advisory's
  workaround). The x86_64 kernel changes: dalek's AVX2 and IFMA code is no longer compiled into it. It ran the
  serial code before, so nothing it executes changes.
- `scripts/check-no-ifma.sh` (new, with `--self-test`): fails on an x86_64 ELF with an IFMA instruction.
  `make build ARCH=x86_64` and `make edition-example ARCH=x86_64` run it on what they built; `make check` and the
  CI lint job run the self-test.
- `urmqtt-config` (so `urmqtt-disk` too) and `urmqtt-control` do not compile on x86_64 without the cfg
  (`compile_error!`): `RUSTFLAGS` in the environment replaces the flags of `.cargo/config.toml`.
- Host tests: `dalek_vector_backends_are_never_granted` (`crates/dispatch`), and upstream's regression vector
  plus a check of the cfg on x86_64 (`crates/tls/tests/dalek_backend.rs`).
- `make fuzz` passes the flag in its `RUSTFLAGS`.
- `deny.toml`: one `ignore` entry with the reason and `expiry = "2027-03-14"`. The key needs cargo-deny 0.21;
  `make supply-chain` checks the local version first. **The owner's cargo-deny on this Mac is 0.20.2 and must be
  updated** (`cargo install cargo-deny --locked`), or `make supply-chain` stops with that message.

## Decisions

| ADR | Decision |
|---|---|
| ADR-395 | Yanked versions replaced; pull request 22 at its versions; `zeroize` 1.9.2 not taken; exemptions moved, none added; pull request 19; the four majors left to D-17 |
| ADR-396 | The triage of RUSTSEC-2026-0620; the serial backend on x86_64; the three guards against losing the flag; the ignore entry |
| ADR-397 | The ignore entry expires by cargo-deny's own `expiry` (2027-03-14), which ties it to the action update |

## Configuration format and store schema numbers

None. No configuration key was added or changed.

## Tests run

All on the Mac (Apple silicon), 2026-12-14, with the pinned nightly. aarch64 smoke under HVF, x86_64 smoke under
TCG. "pass" counts are those the tools printed.

| Command | Result |
|---|---|
| cargo-deny 0.22.0 `check advisories bans licenses sources` (root) | advisories ok, bans ok, licenses ok, sources ok |
| cargo-deny 0.22.0 `--manifest-path fuzz/Cargo.toml check advisories` | ok (was: 1 vulnerability, 4 yanked) |
| cargo-deny 0.22.0 `--manifest-path examples/edition/Cargo.toml check advisories` | ok (not read by the workflow; checked anyway) |
| `cargo vet --locked` | 39 fully audited, 140 exempted (as on `main`) |
| `scripts/vet-exemptions.py --check`, `scripts/audit-inventory.py --check`, `scripts/sbom.py --check` | ok (225 components) |
| `scripts/check-lock-subset.py examples/edition/Cargo.lock Cargo.lock` | 115 packages, all in `Cargo.lock` |
| `scripts/check-no-ifma.sh --self-test` | ok |
| `make build ARCH=x86_64`, `make build` | both kernels build; the x86_64 one: "no AVX-512 IFMA instruction" (a kernel from `main`: 277) |
| `make edition-example ARCH=x86_64`, `make edition-example` | both build; the x86_64 one passes the IFMA check |
| `cargo test --locked --workspace` (host, aarch64-apple-darwin) | 1643 passed, 0 failed (116 test binaries) |
| `cargo test --locked -p urmqtt-tls -p urmqtt-dispatch -p urmqtt-config-tool -p urmqtt-control-tool` (after the last code change) | 137 passed, 0 failed |
| `cargo check --target x86_64-apple-darwin` of `urmqtt-config`, `urmqtt-disk`, `urmqtt-control` | passes with the configuration; with `RUSTFLAGS` set, stops at the `compile_error!` |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | clean |
| `make clippy-kernel` (aarch64), `make check-x86` | clean |
| `examples/edition`: `cargo clippy --locked --all-targets -- -D warnings` | clean |
| `cargo fmt --all --check`, `typos` | clean |
| `make fuzz T=... FUZZ_TIME=60`, `-jobs=1`: `control_message`, `cfg_blob`, `config_parse`, `tls_record`, `x509_identity`, `diff_sha256` | no crash; 0.55 M to 12.6 M runs each |
| `scripts/smoke.sh --accels hvf`, aarch64, scenarios `boot-acpi boot-dtb crypto-soft sealed-write mqtt-tls control dp-bench config_packed`, `SMOKE_PORT=31040` | 31 passed, 0 failed |
| `scripts/smoke.sh --arch x86_64 --accels tcg`, scenarios `x86-disk-q35 x86-crypto-soft mqtt-tls control dp-bench config_packed` (the run also took the x86 boot and fault scenarios), `SMOKE_PORT=31040` | 37 passed, 0 failed |
| `make builder-test` | 166 passed, 1 failed, 2 skipped; the same failure on `main` (see below) |

The first aarch64 smoke attempt stopped in the harness (`sealed-write-hvf.log` not written while the x86_64 run
shared the machine); the second run of the same scenarios passed. The smoke ran the kernels built before the
first commit of this branch; the rebuild in the resumed session (after that commit) recompiled only
`urmqtt-kernel`, gave images of the same sizes and a different SHA-256, as expected: the image embeds the
`git describe` version, which the commit changed. The smoke was not repeated on the rebuilt images. The fuzz runs, the smoke and the full host test were run by the first
attempt of this item; the resumed session re-ran cargo-deny, cargo-vet and the generated-file checks (and found
`docs/audit/vet-exemptions.md` out of date: `curve25519-dalek-derive` left the kernel's build-time list once the
serial backend was set, and `cc` 1.13.0 entered it; regenerated), the formatting and the typo check, and rebuilt
both kernels.

## The D-17 migration: an assessment (not done here; the owner decides)

**Where the tree stands.** Two generations of RustCrypto live side by side today.

- Already on the new one (since the P-256 work): `p256` 0.14, `ecdsa` 0.17, `elliptic-curve` 0.14, `sha2` 0.11,
  `digest` 0.11, `hmac` 0.13, `hkdf` 0.13, `signature` 3, `crypto-common` 0.2, `hybrid-array`, `cpufeatures` 0.3,
  and `rand_core` 0.10 (only through those crates).
- Still on the old one, three separate islands:
  - **dalek:** `curve25519-dalek` 4.1.3, `ed25519-dalek` 2.2, `ed25519` 2, `x25519-dalek` 2 (a dev-dependency of
    `crates/x25519`), which keep `sha2` 0.10, `digest` 0.10, `block-buffer` 0.10, `signature` 2 in the tree.
  - **the RNG:** `rand_core` 0.6 (direct in `crates/tls`, `crates/nistz256`, `crates/x25519`) and `rand_chacha`
    0.3 with `ppv-lite86` and `zerocopy`.
  - **the AEADs:** `aes` 0.8, `aes-gcm` 0.10, `chacha20poly1305` 0.10 with `chacha20` 0.9, `cipher` 0.4, `aead`
    0.5, `ctr` 0.9, `ghash` 0.5, `polyval` 0.6, `poly1305` 0.8, `universal-hash` 0.5, `inout` 0.1,
    `generic-array`, `crypto-common` 0.1, `opaque-debug`.
- `cpufeatures` 0.2.17 (vendored, patched) is asked by `aes` 0.8, `chacha20` 0.9, `polyval`, `poly1305`, `sha2`
  0.10 and `curve25519-dalek` 4: by the old generation only.

**The four open pull requests cannot be merged one by one.** Each bumps one crate of a set that has to move
together, and each is red (14: 24 jobs failed, 15: 25, 16: 25, 17: 22):

- 17 (`x25519-dalek` 3) moves a dev-dependency only and puts `curve25519-dalek` 4 and 5 in the tree at once.
- 14 (`rand_core` 0.10) leaves `rand_chacha` 0.3, which needs 0.6.
- 15 (`chacha20poly1305` 0.11) and 16 (`aes` 0.9) are two halves of one change: both need `cipher` 0.5 and `aead`
  0.6, and `aes-gcm` 0.10 cannot use `aes` 0.9.

Close them when the matching migration below lands; Dependabot's "majors one at a time" (the rule chosen after
PR 1) does not fit crates that share a trait crate. A group per island (`dalek`, `aead`) for major updates would.

**Proposed order: dalek, then the RNG, then the AEADs.** Three changes, each with its own ADR, never together.

| Step | Moves | Size | Risk | Why here |
|---|---|---|---|---|
| 1. dalek | `curve25519-dalek` 5.1 (or later), `ed25519-dalek` 3, `ed25519` 3, `x25519-dalek` 3 | S to M | medium-low | It closes RUSTSEC-2026-0620, whose ignore entry expires on 2027-03-14. Smallest surface |
| 2. RNG | `rand_core` 0.10, `rand_chacha` 0.10 (or `chacha20` 0.10's generator, already in the tree) | S | medium | The root of every key; alone, so a failed test has one cause |
| 3. AEADs | `aes` 0.9, `aes-gcm` 0.11, `chacha20poly1305` 0.11 and their eleven companions | L | high | Every TLS byte, the session tickets and the encrypted disk; after 1, so the vendored `cpufeatures` 0.2.17 can go in the same change |

**Step 1, dalek. What it touches.** Three verification calls (`crates/cfg/src/blob.rs` the configuration
signature, `crates/control/src/lib.rs` control messages, `tools/config/src/minisign.rs` the release signature),
signing in the tools and tests (about 15 files name a dalek crate), and `MontgomeryPoint::mul_base_clamped` for
the X25519 key share in `crates/tls/src/provider/kx.rs`. What it needs:

- An answer to "is `verify_strict` exactly as strict as before?" (small-order keys, non-canonical `S`, the
  cofactor rule). Acceptance of a configuration, a control message and a release depends on it. A differential
  test for one release: `ed25519-dalek` 2 kept as a renamed dev-dependency and a fuzz target that feeds both the
  same key, message and signature; plus the RFC 8032 vectors and the existing vectors of `crates/control`.
- `curve25519-dalek` 5 selects its AVX-512 backend again at run time on a recent compiler (the advisory's table,
  row 5.0.0), now through `cpufeatures` 0.3, which is patched too: the kernel still refuses. Decide whether the
  kernel keeps the serial flag (recommended: the kernel keeps no AVX state, and `check-no-ifma.sh` then stays an
  invariant of the image) and whether the host tools get AVX2 back. Remove the ignore entry and the
  `compile_error!` guards (the list is in SUPPLY-CHAIN.md section 4.1).
- `x25519-dalek` 3 needs `rand_core` 0.10 unconditionally; it is a dev-dependency, so only host tests see it.
- Re-run: boot KATs and the crypto profile on both architectures, smoke `config_packed`, `control`, `mqtt-tls`,
  the fuzz targets `control_message`, `control_account`, `cfg_blob`, Miri on `urmqtt-cfg` and `urmqtt-control`,
  `make ct` (the key share is dalek's fixed-base table; CRYPTO.md says it is not covered today).
- cargo-vet: four exemption versions change; `fiat-crypto` 0.3 replaces 0.2; `sha2` 0.10, `digest` 0.10,
  `block-buffer` 0.10 and `signature` 2 leave the tree (four exemptions fewer in the TCB, if nothing else pulls
  them).
- The SHA-512 of Ed25519 moves from `sha2` 0.10 to 0.11, so to `cpufeatures` 0.3: check which hardware backend
  it asks the dispatch for and whether the dispatch table should know it.

**Step 2, the RNG. What it touches.** `crates/tls/src/rng.rs` (the CSPRNG behind every key, `rand_chacha`'s
`ChaCha20Rng`, our `RngCore`/`CryptoRng` implementation), two files in `crates/nistz256`, one in `crates/x25519`.
What it needs:

- An ADR for the trait mapping: `rand_core` 0.10 reorganised the traits (fallible and infallible generators are
  distinct). H0-W6 made every random-number failure fatal; the new shape must keep that, with a test.
- A known-answer test of the generator's stream for a fixed seed before and after. A changed stream is not a
  weakness, but it must be a decision, not a surprise.
- A choice: `rand_chacha` 0.10, or the generator of `chacha20` 0.10, which is already linked and would drop
  `rand_chacha`, `ppv-lite86` and `zerocopy` from the TCB.
- Re-run: the entropy tests, smoke `no_hw_rng` and `entropy_option`, Miri on `urmqtt-tls`, and one full
  handshake suite (`mqtt-tls`, the tlsfuzzer probes).

**Step 3, the AEADs. What it touches.** Record protection (`crates/tls`: about ten files), session tickets, the
kernel's boot KATs, the disk encryption in `crates/store` (it uses `aes` directly with `GenericArray`), three
fuzz targets, the dispatch table. What it needs:

- The API moved: `AeadInPlace` became `AeadInOut` (`aead` 0.6), `GenericArray` became `hybrid_array::Array`,
  `KeyInit` moved. Mechanical, but in the code that protects every byte.
- **The backend switches.** `.cargo/config.toml` passes `--cfg aes_armv8`, `polyval_armv8`,
  `chacha20_force_neon`; `crates/dispatch` reads the same cfgs to say which backend is built; the lints and
  `FUZZ_RUSTFLAGS` name them. Whether the new crates still use these names, or detect at run time, has to be read
  in their sources (not done here), and the dispatch table and its boot line (`crypto: aes-gcm=... ghash=...`)
  re-derived. Also read what they ask `cpufeatures` for on x86_64 (VAES, AVX-512): the kernel must go on refusing.
- Compatibility that must not break: a disk encrypted by v0.6.0 opens (a stored fixture, the IEEE 1619 XTS
  vectors, smoke `storage-encrypted` and `unlock`); a session ticket's format; the TLS KATs.
- Re-run: boot KATs on every backend (`crypto-soft` and the hardware ones, both architectures), the four `diff_*`
  fuzz targets against ring for longer than the CI minute, `tls_record`, `disk_crypt`, Miri, `make ct` (the tag
  checks), `crypto-bench` and the handshake and throughput numbers of PERFORMANCE.md, under HVF and on a KVM VPS
  (the backends change, so the published numbers do).
- `vendor/cpufeatures-0.2.17` and its patch can be deleted once this and step 1 are done (nothing asks 0.2 any
  more); `vendor/README.md`, the SBOM script and `[patch.crates-io]` in three manifests follow.
- cargo-vet: about twelve exemption versions change and `generic-array`, `crypto-common` 0.1, `inout` 0.1,
  `opaque-debug`, `chacha20` 0.9 leave the tree.

**After all three:** one generation; seven of the eight duplicate crates cargo-deny lists today (`block-buffer`,
`cpufeatures`, `crypto-common`, `digest`, `rand_core`, `sha2`, `signature`) should be single again; one vendored
`cpufeatures` instead of two.

**Not assessed:** the amount of code change was estimated from where the names occur (`grep`), not by trying the
migration; no new-generation crate source was read; `ed25519-dalek` 3's changelog was not read for behaviour
changes of `verify_strict`.

## Not done, not verified

- **No CPU with AVX-512 IFMA was used.** Everything ran on Apple silicon (aarch64) and, for x86_64, under QEMU
  TCG (whose CPU model has no IFMA). That the host tools of v0.6.0 select the faulty backend on such a CPU is
  read from dalek's source and the advisory, not observed. The regression vector has only run where the serial
  code is the only one.
- **The x86_64 guards ran on the Mac only.** CI's build jobs run on `ubuntu-24.04-arm`; no CI job builds an
  x86_64 host tool, so the `compile_error!` guards are exercised in CI only when someone builds on an x86_64 host.
  The IFMA check of the image runs on every `make build ARCH=x86_64`, and its self-test in the lint job.
- **Test builds that set `RUSTFLAGS`** (`scripts/sanitize.sh`, `scripts/fuzz-coverage.sh`, `cargo kani`) still
  compile dalek's vector backends on an x86_64 host. None of them is shipped (ADR-396, "Limits").
- **`make builder-test`: 166 of 169 pass, 1 fails, 2 skipped**, the failure being "the build ends in a result card,
  without a dialog in the way" (`tools/builder/test/simple.test.mjs`, a page error in the headless browser). It
  fails the same way on an untouched checkout of `main` at 73443df (run in a scratch copy), so it is not caused by
  this branch; it was not investigated further (the builder is outside this item).
- **No KVM VPS run**, no `make repro`, no `make ct`, no Miri, no Kani for this item: the kernel's code is the
  same apart from the dalek backend that it never executed, and the crate updates were covered by the host
  tests, the smoke scenarios and the fuzz targets below. The `zeroize` 1.9.2 delta and the `cc` 1.11.0 to 1.13.0
  delta were not reviewed (no `cargo vet certify`).
- **The CI workflows were not run** (no push from this step). The scheduled job is shown green only by running
  cargo-deny 0.22.0 locally against the database of 2026-12-14; it fails again whenever a new advisory or a yank
  lands, and on 2027-03-14 when the ignore entry expires.
- The owner's local `cargo-deny` (0.20.2) is too old for `deny.toml` now; `make supply-chain` says so and stops.
  The checks below used the release binary of cargo-deny 0.22.0 for aarch64-apple-darwin in a scratch directory.
- The four major updates (pull requests 14 to 17) are not taken (D-17), by instruction.

## Proposed text

**CHANGELOG (Security):**

- RUSTSEC-2026-0620 (`curve25519-dalek` 4.1.3, wrong results in its AVX-512 IFMA backend): no released image was
  affected (the kernel never enables AVX). From this version the faulty code is not compiled into x86_64 images
  or host tools at all, and the build checks it (ADR-396). The host tools of earlier versions, built with a
  nightly compiler and run on an x86_64 CPU with AVX-512 IFMA, used that backend to verify signatures; upstream's
  stated worst case is a valid signature refused. Rebuild the tools from this version.

**CHANGELOG (Changed):**

- Dependencies: `ecdsa` 0.17.1 and `serde` 1.0.230 replace yanked versions; `rustls` 0.23.48, `sha2` 0.11.3,
  `x509-cert` 0.3.1, `toml` 1.2.0, `cc` 1.13.0, `rcgen` 0.14.11. `zeroize` stays at the audited 1.9.1 (ADR-395).
- CI: cargo-deny 0.22.0, typos 1.52.2, CodeQL action 4.39.4, scorecard action 2.6.0 and three more, pinned by
  commit. `make supply-chain` needs cargo-deny 0.21 or later.
- `make build ARCH=x86_64` fails if the image contains an AVX-512 IFMA instruction (`scripts/check-no-ifma.sh`).

**KNOWN-ISSUES:**

- `curve25519-dalek` is 4.1.3, for which RUSTSEC-2026-0620 is open; it is ignored in `deny.toml` until
  2027-03-14 because the faulty backend is not built (ADR-396). The fix is the dalek migration of D-17. Building
  the host tools on x86_64 with `RUSTFLAGS` set needs `--cfg curve25519_dalek_backend="serial"` added to it, or
  the build stops with that message. Not verified on a CPU with AVX-512 IFMA.
- `zeroize` 1.9.2 is not taken until an imported audit covers it or its delta is reviewed (ADR-395).

**ROADMAP status line (D-17):** open, and now with a date: the ignore entry for RUSTSEC-2026-0620 expires on
2027-03-14, and the dalek step of the migration ends it. An assessment of the order (dalek, RNG, AEADs) is in
docs/v0.7.0-notes/advisories-deps.md. Pull requests 22 and 19 are replaced by this change and can be closed;
14 to 17 stay open for D-17.

**For the owner, by hand:** close issue 21 when this is merged and the job is green; close pull requests 22
and 19; update the local cargo-deny.

## For the merge step

- `supply-chain/config.toml`, `docs/audit/vet-exemptions.md`, `docs/audit/inventory.md`: another item
  (the cargo-vet imports) may touch them. Resolve by taking both sets of version changes, then
  `cargo vet --locked`, `scripts/vet-exemptions.py`, `scripts/audit-inventory.py`.
- `.github/workflows/ci.yml`: one added step in the lint job (the `check-no-ifma.sh` self-test) and seven SHA
  lines; another item works on CI.
- `Cargo.lock`, `fuzz/Cargo.lock`, `examples/edition/Cargo.lock`: if another item adds a dependency, re-resolve
  with `cargo update -p NAME --precise VERSION` for the versions of the table above, do not run a bare
  `cargo update` (it takes `zeroize` 1.9.2 and whatever is newest).
- The inventory (`docs/audit/inventory.md`) counts lines: regenerate it after the merge.
