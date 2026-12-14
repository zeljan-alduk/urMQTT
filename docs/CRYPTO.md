# Cryptography

> Status: H2. What runs, where its keys live, and which test checks each
> claim. The threat model is [SECURITY.md](SECURITY.md); decisions are ADR-029
> (record layer), ADR-034 (memory per connection), ADR-041/053 (CPU dispatch,
> hardware backends) and ADR-054 (session tickets).

## Primitives

| Use | Algorithm | Implementation | Backend on aarch64 (ADR-053) |
|---|---|---|---|
| TLS record protection | AES-128-GCM, ChaCha20-Poly1305 | RustCrypto `aes-gcm` 0.10, `chacha20poly1305` 0.10 | ARMv8 AES + PMULL; NEON |
| TLS key schedule, HKDF-Expand-Label | HMAC-SHA-256 | RustCrypto `hkdf`, `hmac`, `sha2` 0.11 | ARMv8 SHA2 |
| Key exchange | X25519, ECDHE P-256 | X25519: `urmqtt-x25519` for the shared secret (4x64 ladder, ADR-131, ADR-259), `curve25519-dalek` 4's fixed-base table for the key share; P-256: `urmqtt-nistz256` (OpenSSL's `nistz256` assembly, ADR-130, ADR-255), `p256` 0.14 for parsing and fallbacks | X25519 shared secret: `mul`/`umulh` inline assembly (`x25519=armv8`, ADR-259), key share portable (dalek); P-256 ARMv8 assembly (`nistz256-armv8`) |
| Signatures (server, client certificates) | ECDSA P-256 / SHA-256 | `urmqtt-nistz256` (sign, verify, trust-anchor tables; verification by a width-5 NAF and `p256`'s variable-time scalar inversion, ADR-259), `p256` 0.14, rustls-webpki | ARMv8 assembly (`nistz256-armv8`) |
| Control messages (H1), the configuration signature (C1) | Ed25519 (`verify_strict`) | `ed25519-dalek` 2.2 on `curve25519-dalek` 4.1.3, its **serial backend on every target** (on x86_64 by a build flag since ADR-396: the crate's AVX2 and AVX-512 IFMA code is not compiled, RUSTSEC-2026-0620) | portable (SHA-512) |
| Session tickets | ChaCha20-Poly1305 | `chacha20poly1305` 0.10 | NEON |
| CSPRNG | ChaCha20 (`rand_chacha`), seeded from RNDR / virtio-rng / jitter | `tls/src/rng.rs` (ADR-038) | — |
| Storage checksums (not a MAC) | CRC-32C | `store/src/crc.rs` | ARMv8 CRC32 |

Only TLS 1.3 is compiled into the protocol list. The suites are
`TLS13_AES_128_GCM_SHA256` and `TLS13_CHACHA20_POLY1305_SHA256`; the groups are
X25519 and secp256r1.

**Known answers at boot** (`urmqtt_tls::kat`, ADR-053) run in every image
before any TLS or storage work, on the backends the CPU dispatch chose:
- AES-128-GCM: McGrew–Viega test case 4;
- ChaCha20-Poly1305: RFC 8439 §2.8.2;
- SHA-256: FIPS 180-2, one-shot and streamed;
- HMAC-SHA-256: RFC 4231 test case 2;
- ECDSA P-256: RFC 6979 A.2.5 (public key, the deterministic signature of
  "sample", and its verification through a trust-anchor table, with a
  tampered message rejected);
- ECDH P-256: RFC 5903 §8.1 (both public keys and the shared secret);
- X25519: RFC 7748 §5.2 and §6.1;
- CRC-32C.

The P-256 and X25519 vectors run through the same functions the handshake
calls (`provider::fastec`), so on x86_64 and aarch64 they test the assembly.
The boot line names the symmetric ones only; a P-256 or X25519 mismatch stops
the boot the same way.

A mismatch stops the boot.

## The handshake

The handshake is rustls 0.23.48 (unbuffered, `no_std`) with our provider over
the primitives above. Its configuration (`tls/src/server.rs`):

- **Mutual TLS, always.** The client verifier is webpki over the operational
  and bootstrap trust anchors (H1). Revocation is checked during verification,
  and again on every resumption (the chain from the ticket is verified again).
- **0-RTT is off, twice over.**
  - `max_early_data_size = 0`, and the configuration key `tls.early_data = true`
    fails the build (config-schema `early_data_fails_the_build`).
  - Independently, rustls never allows early data with stateless tickets
    (RFC 8446 §8.1). A client that asks for 0-RTT gets tickets without
    `early_data` (`zero_rtt_is_never_offered`), and early data that a client
    sends anyway is skipped (tlsfuzzer `early_data offered without a PSK`).
- **Resumption only with (EC)DHE** (`psk_dhe_ke`), so resumed sessions keep
  forward secrecy. A client that offers no `psk_key_exchange_modes` gets no
  ticket.
- **Alerts.** rustls queues its fatal alert when it rejects a handshake. The
  unbuffered API only emits it on the next call, so the server makes that call
  (`flush_alert`). The peer then sees `certificate_required`,
  `certificate_expired`, `bad_certificate` and so on, not a bare close
  (`fatal_alerts_reach_the_peer`).

## The record layer (after the handshake)

The record layer is our own, in `tls/src/record.rs` (ADR-029). After the
handshake, rustls's connection is turned into traffic secrets and dropped.
The two application traffic secrets come from rustls's key log, which each
session gets for itself: `accept` copies the shared `ServerConfig` with a key
log that writes into that session's capture only, wiped when the handshake
completes or the session is dropped (ADR-340). No table is shared between
handshakes, and the ClientHello random plays no part.

- **State per direction:** the 32-byte traffic secret and the 64-bit sequence
  number, 40 bytes in all. The secret is zeroised on drop. No expanded key
  schedule is kept: the AEAD key and IV are derived again for every record with
  HKDF-Expand-Label (`"tls13 key"`, `"tls13 iv"`, RFC 8446 §7.3). The cipher
  lives on the stack and the derived key is wiped when it goes out of scope
  (`record::Key`). That trades about a microsecond per record for memory
  (ADR-034).
- **Nonce:** the IV XOR the sequence number, big-endian in the low 8 bytes
  (RFC 8446 §5.3).
- **Associated data:** the 5-byte record header (`23 03 03` + length).
- **Sending:**
  - plaintext goes in records of at most 2^14 bytes, with the content type
    appended and no padding;
  - close_notify is an encrypted `alert(1, 0)`.
- **Receiving:**
  - the outer type must be `application_data` with version `03 03`;
  - the ciphertext is at most 2^14 + 256 bytes, the inner plaintext at most
    2^14 + 1 bytes (`record_overflow` otherwise, `inner_plaintext_over_the_limit_is_record_overflow`);
  - zero padding is stripped and the last non-zero byte is the content type;
  - application data of length 0 is allowed;
  - the only post-handshake handshake message accepted is a KeyUpdate in a
    record of its own; everything else is `unexpected_message`.
- **KeyUpdate** (RFC 8446 §4.6.3, §7.2):
  - the next secret is HKDF-Expand-Label(secret, `"traffic upd"`) and the
    sequence number restarts at 0;
  - a peer's `update_requested` is answered with our own KeyUpdate
    (`update_not_requested`) under the old keys, and then we rotate;
  - we rotate our sending keys ourselves before the AES-GCM confidentiality
    limit of 2^24 records (`AES_GCM_RECORD_LIMIT`, RFC 8446 §5.5). ChaCha20 has
    no practical limit;
  - the sequence number never wraps: at 2^64 − 1 the connection ends.
- **Errors end the connection with a fatal alert** (RFC 8446 §6.2), sent
  encrypted under the current keys:

  | Condition | Alert |
  |---|---|
  | authentication failure (any tampering, wrong keys, record too short for a tag) | `bad_record_mac` (20) |
  | ciphertext over 2^14 + 256, inner plaintext over 2^14 + 1 | `record_overflow` (22) |
  | wrong outer type or version, CCS after the handshake, no or unknown inner content type, handshake messages other than one KeyUpdate | `unexpected_message` (10) |
  | sequence number exhausted | `internal_error` (80) |

  After a fatal alert nothing more is sent, not even close_notify. A received
  fatal alert ends the connection silently.
- **close_notify** is answered with our own close_notify before the TCP close
  (RFC 8446 §6.1).

**Vectors and references.** The key and IV derivation follows RFC 8448 §3
(`rfc8448_application_keys`). `diff_tls_record` fuzzes byte-identical records
against rustls's own record layer, with rustls's key schedule and `ring`'s AEAD
(10 min clean on aarch64: 24.5 M runs). The fuzz target `tls_record` covers
hostile input.

## Session tickets (ADR-054)

The ticket keys used to be derived from the server key, which is inside every
image (H0-W4). They are now:

- **Random per boot**, from the CSPRNG. They are never derived from the image
  and never written anywhere: a copy of the image or of the disk cannot forge a
  ticket.
- **Rotated by uptime:** a key is current for 12 h, then previous for 12 h,
  then zeroised in place. The ticket lifetime is 12 h, so every ticket opens
  for its whole lifetime and never longer.
  - The two key slots are fixed and keys never move, so no copy is left behind
    (`retired_keys_are_zeroised_in_place`).
  - Monotonic time drives the rotation, so it needs no wall clock and a clock
    cannot move it.
- **Ticket format:** `key id (4) || nonce (12) || ChaCha20-Poly1305(state)`,
  with `"urmqtt ticket v2" || key id` as associated data and a fresh random
  nonce per ticket. Key ids are random, so a ticket from another boot or replica
  names no key here.
- **Refusals** are a quiet full handshake, counted as
  `urmqtt.tls.resume_refused.{expired,unknown_key,invalid,malformed}` and
  logged at powers of two. Key changes are logged.
- If the CSPRNG fails, no ticket is issued (`tls.tickets_not_issued`).
- **Cost:** after a restart every device does one full handshake. That is the
  load the M16 storm scenario already measures, since its clients never resume.

Tests:
- host tests: rotation boundaries, every second of four intervals, long sleep,
  a forged bit at every position, a foreign key, the pre-H2 format, RNG
  failure and zeroisation;
- `ticket_from_another_boot_means_full_handshake`;
- smoke `ticket-rotation` (`test=ticket-rotate:20`): a ticket from late in the
  first interval resumes after the rotation;
- smoke `ticket-restart`: a ticket from before a reboot does not resume, and is
  counted as `unknown_key`.

## Constant time

| What | How | Checked by |
|---|---|---|
| AEAD tag checks (records, tickets) | RustCrypto (`subtle`) | `make ct`: `forged_record_rejection_is_constant_time` (both suites), `forged_ticket_rejection_is_constant_time` |
| Comparing our derived record keys and IVs with rustls's | `server::ct_eq` (`subtle`) | `secret_comparison_is_constant_time` |
| P-256 secret scalars: key generation, ECDH, the signing nonce (ADR-130, ADR-255) | `nistz256`: whole-table scans (assembly on x86_64, masked Rust on aarch64), branch-free negation, the assembly's complete addition | `make ct`: `p256_key_generation_is_constant_time`, `p256_ecdh_is_constant_time`, `p256_signing_is_constant_time` (the key), `p256_signing_nonce_is_constant_time` (the nonce), control `harness_detects_a_variable_time_scalar_multiplication` |
| X25519 secret scalar: the shared secret (ADR-131, ADR-259) | the RFC 7748 ladder with a branch-free swap; field arithmetic without branches or value-dependent addresses (MULX/ADX on x86_64, `mul`/`umulh` inline assembly on AArch64) | `make ct`: `x25519_ladder_is_constant_time` (the key share, dalek's table, is not measured) |
| Signature checks (ECDSA, Ed25519) | `nistz256` / `p256`, `ed25519-dalek` | none needed: the inputs are public (verification is variable time by design: since ADR-259 a width-5 NAF and a variable-time inversion of s) |
| SYN-cookie MAC check | one 32-bit integer compare, no early exit | review |
| Ticket key id lookup | not secret (sent in the clear) | review |

`make ct` runs dudect-style tests (Welch's t-test on interleaved, randomly
ordered classes, release build). The method:
- Inputs are prepared outside the timed region, in **one** buffer for both
  classes, and both classes write the same bytes; only the values differ.
  The first version used one buffer per class. On the CI arm64 runner that
  showed |t| = 8 to 16 for `ct_eq` and the AES-GCM tag check, which was cache
  and alignment, not the code.
- A case fails only if three runs all exceed the bound. A real leak is there
  every time; noise on a shared machine is not.
- A negative control, a byte-wise comparison with early exit, must be
  detected by the same harness.

Measured on an M4 Pro (six runs, range):

| Case | |t| |
|---|---:|
| byte-wise comparison with early exit (control) | 4352–5601 |
| `ct_eq` | 0.3–4.0 |
| AES-128-GCM bad tag | 0.3–2.2 |
| ChaCha20-Poly1305 bad tag | 0.7–2.1 |
| ticket bad tag | 0.6–4.3 |

The bound is 7 (dudect: < 4.5 "probably constant time", > 10 "definitely
not"). CI runs `make ct` on the arm64 runner.

**P-256 (ADR-255).** Key generation, ECDH and signing run the production
functions (`provider::fastec`): one class is the fixed scalar 2 (after the
first window every digit is zero, so the scans select "infinity" and the
additions take their infinity branch), the other a fresh random scalar per
measurement, both copied into the same slot untimed; 20 000 measurements per
run (these operations take 7-25 us). Signing also signs a fresh random message
per measurement in **both** classes (see "The signing case" below). The nonce
case times the assembly's `sign` with the nonce as the secret (k = 2 against
random nonces, key and message fixed), on x86_64 and AArch64 Linux only. The control is a double-and-add that skips the
addition for zero bits: it must be detected with the same sample count.
Measured in Docker `linux/arm64` on the M4 Pro (`ecc=nistz256-armv8`, six
runs, range), and once natively on macOS (`portable`, RustCrypto):

| Case | \|t\| nistz256-armv8 | \|t\| portable |
|---|---:|---:|
| double-and-add with skipped additions (control) | 482–749 | 1093 |
| P-256 public key (comb) | 0.8–5.5 | 2.8 |
| P-256 ECDH (variable base) | 0.2–2.1 | 1.9 |
| P-256 ECDSA sign (one fixed message, before ct-dit) | 0.5–1.9 | 0.4 |

What this shows: at this sample size, on this machine, the time does not
depend on whether almost every window digit of the secret scalar is zero;
one public-key run reached 5.5, below the bound but above dudect's 4.5 (the
others: 3.6, 3.3, 2.3, 1.0, 0.8). What it does not show: the absence of
smaller leaks, cache or port side channels (a timing test is not an
analysis), behaviour on a server core (Neoverse N1 has not been measured), or
anything about Ed25519, which is still not measured.

**X25519 (ADR-259).** The ladder the handshake runs for the shared secret
(`urmqtt_x25519::x25519` with `Backend::detect()`: `armv8` in Docker on the
M4 Pro), the all-zero scalar (clamped to 2^254: every ladder bit below the
top one is zero, so no conditional swap ever exchanges anything) against a
random scalar per measurement, the peer's point fixed, 20 000 measurements per
run: |t| = 1.0, 1.2, 2.0, 4.7, 1.4, 1.5 in six runs (bound 7; the P-256
control in the same run 645.6). The same limits as above apply, and PSTATE.DIT
is not set (AUDIT.md A255-W2). The key share (dalek's fixed-base table) is not
part of this case.

**The signing case (ct-dit, ADR-255 amendment).** Until ct-dit the signing
case signed one fixed message. Then the fixed key always produces the same
nonce and the same signature, the random keys a different one each time, and
the classes differ in their public output as well as in the key. On the CI
arm64 runner (Neoverse N2) that case scored 7.0 to 11.7 in every attempt.
Diagnosis there, 24 attempts per line (four jobs):

| Case (arm64 runner) | \|t\| |
|---|---:|
| production sign, one message, d = 2 against random keys | 7.0–11.7 |
| the same with a dense fixed key (`0x5c` x 32) | 14.3–23.0 |
| production sign, random message per measurement, d = 2 | 0.3–4.4 |
| the same, dense fixed key | 0.2–3.5 |
| `nistz256::sign` alone: d = 2, dense d, fixed nonce, k = 2 (each against random) | 0.1–4.3 |
| `nistz256::public_key` alone, d = 2 against random | 0.2–4.8 |
| RFC 6979 nonce generation alone, d = 2 against random | 1.1–5.7 |
| `Signature::to_der` + `Vec`: one signature repeated against varying ones | 48.6–56.9 |

The time came from DER-encoding the signature (variable length), which is
faster for a value encoded over and over: public data, after the secret work.
The case now draws a random message per measurement for both classes, and
the bound is 7 again. After the change, on the runner: signing 1.4 and 1.8,
the nonce case 2.7 and 1.1. The runner's VM does not expose FEAT_DIT, so DIT
was not a factor there (and is not set by urMQTT, AUDIT.md A255-W2).

The review list is the grep `(key|tag|mac|secret|digest|hash|token|cookie)
… (==|!=)` over `crates/*/src`. Every hit is in the table above, or it compares
public data (known-answer outputs, counters, MAC addresses, ACPI signatures).

## Conformance and interop

**tlsfuzzer** (`make conformance`, `scripts/tlsfuzzer/urmqtt_tls13.py`, pinned
tlsfuzzer `5eebc446`, tlslite-ng `7e95ea1a`). The stock scripts expect an HTTP
server without client authentication, so they cannot run against urMQTT as
they are:
- they send `GET /` and expect an answer;
- they never send a client certificate;
- they expect a NewSessionTicket even when the ClientHello offers no PSK
  modes.

The 23 probes below reuse tlsfuzzer's machinery with mutual TLS and MQTT. All
pass under HVF, and CI runs them under TCG:

| Probe | Expected and observed |
|---|---|
| sanity, AES-128-GCM and ChaCha20-Poly1305 | CONNECT/CONNACK, close_notify answered |
| empty client certificate | `certificate_required` |
| CertificateVerify corrupted (3 positions) | fatal alert |
| KeyUpdate `update_requested` / `update_not_requested` / three in a row | our KeyUpdate when requested; PINGRESP under the new keys |
| padding 1, 100, up to the limit | accepted |
| zero-length application data; CONNECT in 1-byte records | accepted |
| 2^14 bytes of plaintext in one record | accepted |
| 2^14 + 1 bytes of plaintext | `record_overflow` |
| record modified (first byte, tag) | `bad_record_mac` |
| inner content type 0; heartbeat (24); ClientHello after the handshake; CCS after the handshake | `unexpected_message` |
| early_data offered without a PSK, garbage early data | skipped, handshake completes |

Two probes were not possible:
- **Padding past the limit:** tlsfuzzer refuses to build it. The host test
  covers it.
- **The stock HTTP-oriented scripts:** they do not apply, as explained above.

**Interop** (`make interop`, `tools/interop/client.c` built against each
library, against one dev VM, HVF on an M4 Pro):

| Library | mTLS + CONNECT | resumption | KeyUpdate | 1-byte records | 16 KiB record |
|---|---|---|---|---|---|
| OpenSSL 3.6.3 | ✅ | ✅ | ✅ | ✅ | ✅ |
| OpenSSL 4.1.0 | ✅ | ✅ | ✅ | ✅ | ✅ |
| wolfSSL 5.9.4 | ✅ | ✅ | ✅ | ✅ | ✅ |
| Mbed TLS 4.2.0 | ✅ | ✅ (server log) | n/a: no KeyUpdate API | ✅ | ✅ |
| rustls 0.23.48 (host tests) | ✅ | ✅ | ✅ | — | — |
| mosquitto 2 (OpenSSL), smoke | ✅ | — | — | — | — |

Resumption is confirmed in the server log as well as by the client. The
wolfSSL in CI is built by `scripts/build-wolfssl.sh` (pinned release, with
`WOLFSSL_TICKET_NONCE_MALLOC`): rustls sends a 32-byte ticket nonce, which
RFC 8446 allows (up to 255 bytes), but a wolfSSL built without that define
(Ubuntu's libwolfssl-dev 5.6.6) accepts 8 and answers the first
NewSessionTicket with an illegal_parameter alert. `scripts/interop.sh`
skips such a build and says why. Not
covered yet: an embedded MQTT client on real firmware (ESP-IDF, or Paho
Embedded over mbedTLS on a device). Mbed TLS above is the library ESP-IDF
uses, run on the host.

## Encryption at rest: AES-256-XTS (S7, ADR-240)

Separate from the TLS code; it protects the data partition, not traffic.

- **Primitive.** AES-256 from the same RustCrypto `aes` crate and hardware
  backends as the AES-GCM above (ARMv8 AES through the sealed dispatch, AES-NI);
  the **XTS mode is ours** (`crates/store/src/crypt.rs`, about 60 lines):
  IEEE 1619 with one 512-byte sector per data unit, the tweak the sector number
  as a 64-bit little-endian integer encrypted under the second key, multiplied
  by the primitive element of GF(2^128) for each 16-byte block. A sector is 32
  blocks, so there is no ciphertext stealing. Checked against the first
  ciphertext block of IEEE 1619 vector 10 (AES-256, data unit `0xff`, 512 bytes)
  and, over the whole 512 bytes in both directions, against a naive reference (u128 tweak arithmetic, one block at a time) for 200 random keys and sectors; the other 31 blocks of the published vector are not compared.
- **Key.** 64 bytes: the data key then the tweak key; the halves must differ
  (XTS requires it) and the key must not be one repeated byte. It comes from
  the configuration (`storage.disk_key`), 512 random bits and not a passphrase,
  so there is no key derivation function. The superblock holds an HMAC-SHA-256
  of a fixed label and the disk UUID under that key, so a wrong key is refused
  before any sector is decrypted; the check tells a guesser nothing but yes or no.
- **Zero ciphertext.** An all-zero sector on the medium is read as zeros and
  never decrypted (holes: never written, discarded, zeroed). The chance that
  real ciphertext is all zero is 2^-4096.
- **What it does not give.** No authentication: a modified ciphertext sector
  decrypts to noise in 16-byte blocks (the CRCs above find it) and sectors can be
  swapped or rolled back. The tweak does not include a write counter, so the same
  sector written twice with the same plaintext gives the same ciphertext (a
  snapshot comparison shows *that* a sector changed, not what it holds). A
  data unit of 512 bytes is far below the 2^20 blocks per key-and-tweak limit
  that IEEE 1619 asks for.
- **Hardware only.** The kernel refuses `storage.encryption` without AES
  instructions (and with `[cpu] disable` turning them off) rather than run the
  software implementation. Throughput: 3.1 GB/s per core in hardware against
  0.25 GB/s in software on the measuring host (PERFORMANCE.md §9).
- **Not measured:** constant-time behaviour of the XTS mode itself (the `aes`
  crate's hardware backends are data-independent; the tweak multiplication is a
  shift and a masked xor with no branch on the tweak, which is derived from the
  key).

