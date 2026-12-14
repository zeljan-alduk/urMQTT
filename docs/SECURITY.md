# Threat model

> Status: H1 (control channel and identity lifecycle added before their
> implementation, as PROMPT-security requires). To report a vulnerability, see [../SECURITY.md](../SECURITY.md).
> Every mitigation below names the test, fuzz target or smoke scenario that
> checks it. A claim without one is listed under [residual risks](#residual-risks).

urMQTT is a single-purpose appliance: one ARM64 VM, one public port (TCP 8883,
TLS 1.3 with client certificates), no shell, no console input, no remote
administration. Configuration changes mean a new image. The one exception is the
identity lifecycle (revocation and the device allowlist, H1): it changes at
runtime through signed control messages on the same MQTT/TLS port. See
[Control channel](#control-channel-h1). A second, **optional and off by default**
exception is a plaintext MQTT port for trusted networks (P1): see
[Plaintext MQTT for trusted networks](#plaintext-mqtt-for-trusted-networks-p1-adr-229-to-adr-231),
which says what it gives up.

## Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Server TLS private key | In the image's configuration slot (ADR-215) | Impersonating the broker; decrypting nothing (TLS 1.3 is forward secret), but accepting devices. |
| Session-ticket keys | Random per boot (CSPRNG), in RAM only; current for 12 h, previous for 12 h, then zeroised (H2, ADR-054) | Forging resumption tickets. Never stored, never derived from the image: a copy of the image or disk forges nothing. |
| Traffic secrets | Per connection, in RAM, zeroized on drop (during the handshake too: one capture per session, ADR-340) | Reading or injecting one device's traffic. |
| Device identities and the revocation list | CA embedded; revocations embedded and in SQLite | Who may connect. |
| Control signing key (Ed25519) | **Offline**, never in the image: a file on an operator machine (dev) or an HSM/KMS behind `urmqtt-control --sign-cmd` (prod). The image holds only the public key (`deploy/<env>/control.pub`). | Revoking, unrevoking and allowlisting devices at runtime. |
| Trust anchors by role | `[trust] operational` and `bootstrap` CA lists, embedded | Which CA grants which rights; rotation with overlap. |
| Plaintext accounts (P1, opt-in) | Salted PBKDF2 hashes in the image's configuration slot (ADR-231), and, with `limits.max_runtime_accounts`, in the data disk's `accounts` table (NOW-15, ADR-285, ADR-286); the passwords are never stored, logged or sent to the broker by the operator tool | Logging in on the plaintext port or over WebSocket as a device. The hashes are public to whoever holds the image or the disk: use long random passwords. |
| Disk key (S7, opt-in) | In the image's configuration slot (`storage.disk_key`), and in RAM while the disk is open (the cipher's round keys, wiped on drop). With `storage.disk_key_source = "console"` (LATER-7) **not in the image**: wrapped in the data partition's key slots under passphrases, unwrapped at boot from what the operator types on the console | Reading a stolen data volume that is not the boot disk; with the console source, also a snapshot of the whole disk and whoever has the ISO (with the key in the image, a snapshot of the single-disk VPS holds the key too: R060-S7, ADR-373). A passphrase guessed offline from a copied header (one PBKDF2 per guess) gives the key (ADR-240, ADR-325). |
| Disk passphrases (LATER-7, opt-in) | Typed on the VM's console at boot, never stored, echoed or logged; the line buffer and the derived keys are wiped | Unlocking a copied disk. The provider's console and the hypervisor see it typed (ADR-326). |
| The bridge's upstream credentials (NEXT-8, opt-in) | In the image's configuration slot: the client key (`bridge.key`) and the MQTT password (`bridge.password_file`), not encrypted there; in RAM while the bridge runs. Never logged, never shown by `urmqtt-config show` | Whoever holds the image can connect to the **upstream broker** as this bridge and do there whatever that account may. This is a credential for another system: give it the right to publish under the bridge's prefix and nothing else (ADR-434). |
| Messages | In flight (RAM), retained and offline queues (SQLite), telemetry (log on the data disk); with the export bridge (NEXT-8), the messages on `bridge.topics` also in its queue (RAM) and at the upstream broker | Confidentiality and integrity of device data. |
| Availability | — | The broker's purpose; the main target of a remote attacker. |

## Trust boundaries

| Boundary | Trusted? | Notes |
|---|---|---|
| Network (TCP 8883, and the L2 segment) | **Untrusted** | Every byte is hostile until TLS client authentication completes, and stays untrusted as MQTT input afterwards. |
| A configured outbound destination (NEXT-7, opt-in: the TLS log collector of `observability.log_tls`) | **Untrusted bytes, authenticated peer** | The broker connects to the address in the image and nowhere else; the peer must present a certificate that chains to `observability.log_tls_ca` for the configured name before a log record is sent. What it sends back is parsed as TCP and TLS only, and discarded. |
| The bridge's upstream broker (NEXT-8, opt-in: `bridge.upstream`) | **Untrusted bytes, authenticated peer, and it receives data** | The broker connects to the address in the image and nowhere else, and sends nothing before the peer presented a certificate that chains to `bridge.ca` for the configured name. After that the upstream **receives every message on `bridge.topics`**: it is trusted with that data, by the owner's choice. What it sends back is parsed as TCP, TLS and three MQTT packets of at most four bytes; anything else ends the connection. It cannot publish into this broker. |
| Plaintext listener (P1, opt-in, `plaintext.enabled`) | **Untrusted, and unencrypted** | Reachable only from `plaintext.allow_from`; a client holds the plaintext role (a narrower ACL, smaller packets, a lower rate, no `$SYS`, no control) and its traffic can be read and changed by anyone on the path. Chosen by the owner for a network the owner controls. |
| Authenticated device | Partially | Restricted by the ACL and every limit below. A device can only harm itself and its own topics. |
| Backend/service identity | More trusted | Wider ACL (`acl.service_*`). Still no query interface and no code execution. |
| Data disk | Integrity-checked | Treated as corruptible (torn writes, bit rot), not as malicious: the hypervisor owns it. |
| Boot image (kernel, command line, configuration) | Trusted | Built reproducibly (M17); dev-only switches are ignored by non-dev builds. |
| Hypervisor / cloud provider | Trusted | It can read memory and disks. urMQTT cannot defend against its host. |
| Build machine and CI | Trusted | Pinned toolchain and dependencies; provenance attestations let others check builds. |

## Attackers

1. **Remote, unauthenticated:** anyone who can reach port 8883. Goals: code
   execution, bypassing authentication, denial of service.
2. **Authenticated device:** holds a valid certificate (possibly a stolen one).
   Goals: other devices' data, denial of service, persistence after revocation.
3. **On-link attacker:** on the same L2 segment as the VM (a shared cloud
   network). Goals: redirecting traffic, spoofing DHCP.
4. **On the path of a plaintext connection (P1, only when the owner enabled it):**
   can read and change everything on port 1883, replay a login and impersonate
   the broker. Not defended against by design; the exposure is limited by who can
   reach the port and by what a plaintext client may do.
5. **Damaged storage:** not an attacker, but the disk content after a crash or
   corruption is untrusted input at boot.

## Attack surface: everything that parses untrusted input

| Input | Parser | Verification |
|---|---|---|
| Ethernet, ARP, IPv4, ICMP, UDP | `urmqtt-net` (own) | unit tests; fuzz `net_frame` |
| DHCP replies | `urmqtt-net::dhcp` (own) | unit tests; fuzz `net_frame` |
| IPv6 header and extension headers, ICMPv6, Neighbour Discovery, SLAAC (NEXT-1, only with `network.ipv6` on) | `urmqtt-net::{ipv6,nd,addr}` (own) | unit tests; fuzz `ipv6_nd`, `net_frame`; smoke `ipv6` (relay probes: fragment, must-not-skip option, off-link NS; an MLDv1 querier; a second node with the link-local address) |
| TCP segments | `urmqtt-tcp` (own) | 17 host tests incl. loss/duplication; fuzz `tcp_segment` |
| TCP segments of an outbound connection: SYN-SENT and after (NEXT-7, ADR-315; only with an outbound user configured) | `urmqtt-tcp` (own, `active.rs`) | the SYN-SENT rules, our client against our server over a lossy link, the H3 model extended to the active open (`model_active`); fuzz `tcp_active` |
| TLS handshake and records from a configured outbound peer (the log collector, ADR-317) | rustls client state machine, webpki server verification (third party), `urmqtt-tls::client` (own glue) | wrong name, unknown issuer, no clock, not-TLS bytes and an oversized record tested; fuzz `tls_client`; smoke `logtls-rogue-collector` |
| MQTT packets from the bridge's upstream broker (NEXT-8, ADR-431; only with `bridge.upstream`) | `urmqtt-bridge` (own; the packet decoder is `urmqtt-mqtt`'s, bounded to four bytes) | a table of 26 inputs that must each end the connection, whole and byte by byte; a property test of the client and its queue; fuzz `bridge_upstream`; smoke `bridge-main`, `bridge-refused` |
| TLS handshake | rustls (no_std, own RustCrypto provider) | upstream fuzzing; mTLS scenarios in smoke (wrong CA, expired, mismatch, revoked) |
| TLS records after the handshake | `urmqtt-tls::record` (own) | unit tests; fuzz `tls_record` (garbage rejected, sealed records round-trip, any changed byte fails) |
| Client certificate identity and serial | `urmqtt-tls::identity` (x509-cert) | fuzz `x509_identity` |
| MQTT packets | `urmqtt-mqtt` (own, `forbid(unsafe_code)`) | spec and property tests; mosquitto interop; fuzz `mqtt_decode`; the MQTT 5.0 codec (ADR-273, reachable since ADR-274): spec-table tests, captured Mosquitto and paho interop, fuzz `mqtt5_packet`, `mqtt5_props`, Kani; the Eclipse Paho interoperability suite |
| MQTT session behaviour, QoS 2 flows (ADR-271), MQTT 5.0 semantics (ADR-274), shared subscriptions and Subscription Identifiers (ADR-275) | `urmqtt-broker` (own, `forbid(unsafe_code)`) | host tests (18 for QoS 2, 35 for 5.0, 20 for shared subscriptions and identifiers), the `qos2_model` proptest (3.1.1 and 5.0 devices, a shared backend), `acl_model` (mixed versions, shared filters), the `shared_model` proptest (three shards; each group exactly once, never across roles); fuzz `broker_input` and `broker_acl` (QoS 2, 5.0 and shared-group seeds) |
| Disk superblock and size table | `urmqtt-store::layout` | fuzz `disk_layout` |
| Telemetry log on the disk | `urmqtt-store::telemetry` | crash and torn-write tests; fuzz `telemetry_recover` |
| SQLite database file | SQLite 3.54.1 (vendored), **in the unprivileged database worker** (H6, ADR-210 to ADR-212) | EL0 / ring 3 in its own address space; fault containment and restart (smoke `worker-contain`, `worker-fault`); `quick_check` at boot, `SQLITE_DBCONFIG_DEFENSIVE`; upstream fuzzing |
| Firmware tables (DTB, ACPI) | `urmqtt-platform` | fuzz `fdt_parse`, `acpi_parse` (trusted source, fuzzed anyway) |
| IOMMU descriptions (DMAR, IVRS, IORT, `arm,smmu-v3` and `iommu-map`) and the units' fault records (ADR-305, ADR-306; read only with `devices.iommu` not `"off"`, except the description, which is parsed at every boot) | `urmqtt-platform::iommu`, `urmqtt-iommu` (own, `deny(unsafe_code)`, no `unsafe`) | host tests with QEMU's table shapes and a QEMU 11.1 DTB; models of the three units; fuzz `iommu_tables`; smoke `SMOKE_ONLY=iommu` |
| Control messages (`$urmqtt/control`, H1) | `urmqtt-control` (own, `forbid(unsafe_code)`, fixed layout) + `ed25519-dalek` `verify_strict` | RFC 8032 vectors, round trip, every flipped byte fails; fuzz `control_message`; smoke `control-*` |
| First packet of a plaintext connection, its CONNECT credentials, the `[plaintext]` entries (CIDRs, accounts, password hashes) | `urmqtt-mqtt` (the same decoder as TLS), `urmqtt-plain` and `urmqtt-cfg::{net,passwd,plain}` (own, `forbid(unsafe_code)` in `urmqtt-plain`) | fuzz `mqtt_decode`, `broker_input` (plaintext connections included), `plain_input` (parsers, allow-list and the table of source addresses against a model); 25 host tests in `urmqtt-plain`; smoke `plaintext-*` |
| The metrics endpoint's HTTP request (one GET or HEAD, at most 2 KiB and 24 header lines; ADR-290 to ADR-293, only when `metrics.enabled`) and the `metrics.allow_from` entries | `urmqtt-http` (own, `no_std`, `forbid(unsafe_code)`, no allocation), `urmqtt-cfg::plain` (the CIDR grammar) | host tests and proptest; fuzz `http_request` (found a bare-LF delimiter disagreement in its first run) and `metrics_render`; smoke `metrics-*` |
| WebSocket opening handshake (one HTTP/1.1 request, at most 4 KiB and 32 header lines) and RFC 6455 frames, `[websocket]` origins and paths (ADR-272) | `urmqtt-ws` (own, `no_std`, `forbid(unsafe_code)`, no allocation), `urmqtt-cfg::ws`; the MQTT bytes inside go to `urmqtt-mqtt` as on the TLS port | RFC 6455 and RFC 3174 vectors, proptest, Kani, Miri; fuzz `ws_upgrade`, `ws_frames`; Autobahn\|Testsuite (0 failed, docs/audit/ws-autobahn.md); smoke `websocket-*` |
| Build-time configuration | `urmqtt-config-schema` | 38 tests; fuzz `config_parse`; invalid configuration fails the build |

CI runs every fuzz target on every push (60 s each), and longer in the
scheduled fuzz workflow.

## STRIDE per component (H10)

One row per component, one cell per threat class, each with what answers it.
"—" means the class does not apply or is out of scope there; "**open**" means
no adequate answer exists yet and the item is in [AUDIT.md](AUDIT.md) §5 or §6.
S spoofing, T tampering, R repudiation, I information disclosure, D denial of
service, E elevation of privilege.

| Component | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| **Network stack** (Ethernet, ARP, IPv4, IPv6, TCP) | forged SYN/ACK/RST: SYN cookies keyed (SipHash, rotating), RFC 5961 checks (both families); **ARP, DHCP and IPv6 Neighbour Discovery are unauthenticated on a shared segment (accepted, static addressing; IPv6 off by default)** | segment injection: sequence and window checks, TLS above | — | none held: no state before the handshake | SYN, ACK, RST floods, slowloris: cookies, rate limits, per-address caps, admission (`tools/attack`) | a parser bug runs in ring 0: Rust, fuzzed (`net_frame`, `ipv6_nd`, `tcp_segment`), Kani, Miri |
| **TLS 1.3** (rustls handshake, own record layer) | mutual TLS, identity from the certificate (CN or SAN URI), revocation list, trust anchors by role; no 0-RTT | AEAD records, per-record keys, fatal alerts | — | forward secret; tickets under random per-boot keys; traffic secrets wiped (H0-W2) | handshake admission, in-flight caps, heap reserve, watchdog budget | rustls and webpki are third party (§6); hand-over code fuzzed and conformance-tested |
| **MQTT broker** (codec, sessions, ACL, retained) | identity fixed by the certificate; client id must match | packet and topic limits, validated UTF-8 | per-identity counters, logs without payloads | device-scoped ACL (`{id}`), reserved namespaces, `$SYS` only for operators | per-device publish rate, subscription, in-flight, queue and retained bounds (AUDIT §6b) | no code path from a message to anything but routing; ACL fuzzer |
| **Control channel** (signed revoke/unrevoke, registry) | Ed25519 signature from an offline key; only listed service identities may publish to it | sequence number, validity window, replay rejected; persisted | the sequence number and the log of each accepted message | — | verification before any work; rate limited like any publish | revocation is the only effect; unrevocation is off by default (`allow_unrevoke`); **theft of the signing key and a service identity is a residual risk** |
| **Operator surface** (`$SYS`, console) | operator identities by exact id over mutual TLS | four fixed commands (`help`, `status`, `log level`, `reboot`), anything else refused; output replayed from a bounded ring | every command is logged with the identity and the text, refused or not | metrics carry no payloads or secrets | at most 5 commands in a burst then one per 2 s; a slow reader loses lines, never blocks the broker; **`reboot` is a denial of service in the wrong hands, which is why operator ids are exact** | no shell and no way to run code; the log level is never above the build-time maximum |
| **Plaintext listener** (P1, opt-in) | **not authenticated by design** beyond the chosen login mode; `auth = "ip"` trusts the source address (documented) | none: nothing protects the path | per-identity counters | none: plaintext; a login can be replayed | SYN-time allow-list, per-address and total caps, lock-out, small packets, own rate | the plaintext role has no service, operator or control rights |
| **WebSocket listener** (ADR-272, opt-in, `wss://` only) | `mtls`: the TLS port's certificate identity; `password`: no client certificate, a user name and password inside TLS, PBKDF2, lock-out; **an origin allowlist against cross-site WebSocket hijacking** (required with passwords) | TLS records; a strict upgrade (duplicate headers refused, no body, no extension) | per-identity counters, refusals by reason | inside TLS; nothing the client sent is echoed in an HTTP answer | upgrade deadline and 4 KiB bound (slowloris), the TLS admission, per-address and total caps, login rate, lock-out; no reassembly buffer, pongs only while output has room | password sessions have their own role (`Role::Web`): no service, operator or control rights, no `$SYS`, own ACL and namespace `$ws/` |
| **Metrics endpoint** (ADR-290, opt-in, plain HTTP) | **none beyond the source address**: an allow-list of networks (required, never "anywhere") applied to the SYN; a forged allowed address is not defended (as plaintext `auth = "ip"`) | none: plain HTTP | counters for refused sources and limits, requests by result | no client data in the text: no label is chosen by a client; load, versions and refusal counts are visible to the allowed networks | 2 KiB and 24-header bound, GET and HEAD only, a fixed answer for everything else, one answer per connection, a deadline from the accept (slowloris), connections per core and per address, 20 scrapes a second per core | read-only: it writes no state and reaches neither the broker's data nor `$SYS`; **never put a public network in `allow_from`** |
| **Configuration and image** (blob, ISO, builder page) | the blob is validated at every boot; signed form available; template ISO refuses to serve | tampered module refused by the loader's hash pin and the blob's fingerprint; a rewritten ISO or disk is detected only under Secure Boot with your own signed, sealed image (LATER-6, ADR-320) | — | the image holds the server key (and the disk key): treat it as a secret | an invalid blob stops boot (fail closed) | production ignores the kernel command line; the builder runs in the user's browser and sends nothing |
| **Data volume** (layout, telemetry, backups) | UUID and CRC on every structure; a damaged or foreign partition is refused, never formatted | torn writes survive by design (A/B superblock, fault-injection loops); **a malicious rewrite of sectors is only detected by the CRCs** | — | optional AES-256-XTS (ADR-240): protects a stolen volume, and with the key from the console (ADR-325) a stolen ISO too | a full or failing disk: bounded ring, scrubbing, backup and restore | parsers fuzzed (`disk_layout`, `disk_backup`, `disk_crypt`, `disk_keyslot`, `telemetry_recover`); XTS has no integrity (sector swap and rollback are possible with write access to the volume) |
| **SQLite worker** (EL0 / ring 3) | — | checked system calls, bounds on every offset and length | — | own address space; no kernel symbol, no allocator | 30 s overrun and fault restart the worker; a restart storm makes storage unavailable | a compromised worker cannot touch kernel memory (`worker-contain`); **the kernel trusts its answers (an empty revocation list un-revokes certificates), there is no KPTI** |
| **Kernel** (memory, interrupts, boot) | — | W^X, locked page tables (**no test writes one**), guard pages, canary, KASLR, allocator checks | fault and panic reports redacted | no secret in logs or reports (`fault-secrets`, `panic-secret`) | watchdog and stuck-core reset | PAC, BTI, MTE (TCG only), poison on free; **no forward-edge CFI; the HHDM base is fixed** |
| **Boot chain** (UEFI, Limine, kernel) | pinned by hash in `limine.conf`, which is enrolled into the loaders (ADR-250); loaders signed with the operator's own key when Secure Boot is used, and the installed disk then sealed to its configuration (ADR-251, ADR-320); **release images are unsigned** | a flipped byte in the kernel, the configuration module or `limine.conf` is refused (`integrity-*`, `config-tampered-refused`) | — | — | a refused boot is the failure mode | the installer entry erases a disk for whoever can use the boot menu (physical or console access, which already allows that) |
| **Time** (RTC, SNTP) | unauthenticated NTP: median of several servers, bounded steps; **NTS out of scope** | lower bound is the build time | — | — | a wrong date refuses handshakes (fail closed) | — |
| **Outbound connections** (NEXT-7: the TLS log collector) | the collector's certificate must chain to `log_tls_ca` (the only anchors) for the configured name or address; no client certificate is offered | TLS 1.3 records; the collector's bytes are discarded | the log says each connection, failure and reconnect | the log lines leave encrypted; no secret, key or payload is in them | a slow or gone collector costs a bounded queue (`log_tls_queue_kb`) and 64 KiB of buffers; reconnects back off to 5 minutes | **destinations come only from the image: no request forgery from remote input**; a parser bug in rustls's client path or webpki is reachable from the configured peer only |
| **The export bridge** (NEXT-8: one upstream MQTT broker) | the upstream's certificate must chain to `bridge.ca` for the configured name before the CONNECT (with the credentials) is sent; towards the upstream the bridge is a client certificate and/or a user name and password | TLS 1.3 records; the upstream cannot publish here (a PUBLISH from it ends the connection) | counters by reason in `$SYS` and the metrics; the log says each connection, session, refusal and fault; QoS 1 messages are acknowledged by the upstream or sent again | the messages on `bridge.topics` leave the deployment, encrypted in transit and readable by the upstream; the password and the key are never logged or shown | a stalled, slow or absent upstream costs a bounded queue (`bridge.queue_messages`, `bridge.queue_kb`) and 64 KiB of buffers; the rest is dropped and counted; reconnects back off to 5 minutes | **the destination and the filters come only from the image**; a device with publish rights on an exported topic decides what is exported there (that is the feature); a parser bug in `urmqtt-bridge` is reachable from the configured upstream only |
| **Observability** (syslog, statsd, console) | plain UDP to a collector on a private network (accepted), or syslog over TLS (above) | — | rate-limited logs | no payloads, keys or certificates in any sink | per-CPU rings drop rather than block | — |
| **Supply chain** (dependencies, build, release) | signed releases (minisign), SLSA provenance | reproducible builds (`make repro`), pinned toolchain and `Cargo.lock` | — | SBOM per release | — | 53 of 67 linked crate versions are cargo-vet exemptions, not audits (SUPPLY-CHAIN.md) |

## Control channel (H1)

Written before the implementation. The control channel changes who may
connect, at runtime and without a new image. It is the only path that
changes state without a new image, so it gets its own model.

**What it is.**
- Reserved topic namespace `$urmqtt/`. A message to the exact topic
  `$urmqtt/control` is not routed to anyone. It is handed to the control
  handler on the DB core.
- Commands: `revoke` and `unrevoke` certificate serials (unrevoke only with
  `control.allow_unrevoke`), `allow` and `disallow` device ids for
  `registry.mode = "allowlist"`, and, only when the image sets
  `limits.max_runtime_accounts` above 0, `set-account` and `remove-account`
  for password accounts of the plaintext and WebSocket listeners (NOW-15,
  ADR-285: below); since v0.6.0 `boot-confirm` and
  `boot-rollback` for the A/B boot slots (ADR-298), whose one item is the
  boot disk's GPT GUID, so a message for one machine is refused by every
  other (`other_disk`).
- No other effect exists. A control message cannot change configuration, run
  code, read data or open a port. The boot commands only confirm the slot on
  trial or switch back to the slot an operator staged before; they cannot put
  anything new on the disk.

**Authenticated twice.**
1. *mTLS identity:* the publisher must be an operational (not bootstrap)
   identity listed in `control.service_ids`. Every other identity's publish to
   `$urmqtt/…` is dropped and counted (`control.dropped_unauthorized`).
   Subscribing to any `$urmqtt/…` filter is refused for every identity. MQTT's
   wildcard rule keeps `#` and `+` from matching `$` topics.
2. *Offline signature:* an Ed25519 signature (RFC 8032, strict verification)
   over a domain-separated, fixed binary encoding of the whole message. The
   signing key is offline. A compromised service identity alone cannot issue
   a command, and neither can the signing key alone.

**Freshness and replay.**
- Each message carries a 64-bit `seq`, which must be strictly greater than the
  last accepted one. The value is persisted in the same SQLite transaction as
  the effect.
- The validity window `not_before`/`not_after` must contain the broker's
  wall clock. It may not be longer than `control.max_message_age_s`.
- Without a trustworthy wall clock (unknown, or before the image's build time,
  H7) every control message is refused.
- Without durable storage every control message is refused, because a
  revocation that disappears at the next boot is worse than none.

**Effect.**
- The handler commits first, then applies the change to the in-memory sets
  that all cores read, then wakes every data core.
- Each core closes its live connections whose certificate serial is newly
  revoked, or whose identity left the allowlist.
- A revoked device is refused at its next full handshake and at its next
  resumption. A full handshake reads the list when the client's Certificate is
  verified and again at its Finished, so a revocation that lands while a client
  holds back the rest of its flight still refuses it (ADR-361, test
  `a_revocation_during_the_clients_flight_refuses_the_handshake`).
- An identity that leaves the allowlist loses its connections that have not sent
  CONNECT yet as well as its sessions, and no connection waits for its CONNECT
  longer than 60 s after its handshake (ADR-362).
- The Will of a connection closed for any of these reasons (revoked, disallowed,
  account removed or changed) is dropped, delayed or not (ADR-364).
- An account that was removed, or whose password hash or class changed, has its
  live plaintext and WebSocket logins closed by the cores that hold them; the
  next login sees the new table.

**Password accounts at run time (NOW-15, ADR-285 to ADR-289).**
- The operator tool hashes the password (PBKDF2-HMAC-SHA-256, at most 100 000
  iterations, a random salt) on the operator's machine and signs only the hash;
  the broker never receives a password from the control channel, stores only
  the hash (store schema 6) and logs only the account's id and class.
- Same authentication as every other command (mTLS service identity, offline
  signature, persisted sequence number, validity window, no durable storage
  means refusal). Off unless the image sets `limits.max_runtime_accounts`; at
  most that many accounts; at most 8 per message; ids use the identity
  characters of `[plaintext]`; the image's own accounts and the service,
  operator and control identities cannot be shadowed.
- A class (`full`, `read-only`, `write-only`) only narrows what the listener's
  `acl_*` patterns give; a run-time account never has the service, operator or
  control role, no `$SYS`, no `$urmqtt/`.
- Login behaves as for the image's accounts: one PBKDF2 per attempt whatever
  the user name, the same answer for unknown user, wrong password and no
  credentials, the lock-out and login rate of the listener.

**Attackers and what stops them.**

| Attacker | Attempt | Stopped by | Test |
|---|---|---|---|
| Any device | publish to `$urmqtt/control` | reserved namespace before the ACL | broker test; smoke `control-from-device` |
| Any device | subscribe to `$urmqtt/#`, `#` | reserved namespace; `$` rule | broker tests |
| Compromised service identity | forge a command | Ed25519 signature | host vectors; smoke `control-forged` |
| Network attacker who recorded a message | replay it | persisted `seq` | host test; smoke `control-replay` |
| Anyone with an old message | delay it | validity window | host test; smoke `control-expired` |
| Malformed message | crash or confuse the decoder | bounded, fixed layout; fuzz `control_message`, `control_account` | fuzz |
| Holder of a service identity or the signing key alone | add or change a password account | both are needed (as for every command); off unless the image sets `limits.max_runtime_accounts` | smoke `accounts-run-time`; host tests in `control` |
| Anyone, in the log or on the wire of the control channel | read a password | the tool sends a hash; the broker logs the id and class only | smoke `accounts-run-time` scans the serial logs for every password and hash |
| Holder of the signing key | give a service or operator name a password, or replace an image account's | refused (`account_shadows_image`); an account's rights are the listener's plaintext role, narrowed by its class | host tests; smoke `image-account-wins` |
| Holder of the control key and a control identity | force the previous release (`boot-rollback`) or confirm a bad one | the same two secrets as a revocation; the message names one disk GUID; the previous slot must be eligible (confirmed, its staging commitment intact) | host tests; smoke `ab-control-confirm-and-rollback` |
| Bootstrap identity | act as a device or service | bootstrap role: only `provision/{id}/#`, its own session namespace, never persistent | broker tests; smoke `bootstrap-role` |
| Unknown device (allowlist mode) | connect | refused after the handshake, counted | smoke `registry-allowlist` |

**Residual risks of the control channel** (also in the table below):
- **Signing-key theft.** Theft of the signing key together with a service
  identity allows arbitrary revocation (denial of service) and, with
  `allow_unrevoke`, un-revoking a stolen device. Keep the key in an HSM or
  KMS. `allow_unrevoke` is off by default.
- **Disk rollback.** Restoring an old snapshot of the data disk restores old
  revocations and an old `seq`. Revocations that must survive anything belong
  in the image's `tls.revoked` list as well. The validity window limits what
  an old message can do after a rollback.
- **Dead service.** Revocation is only as timely as the service that publishes
  it.

## Operator role: `$SYS/` and the console (O1, O2)

Written with the implementation (ADR-060). It adds the one path by which a
remote party can read the kernel log and reset the machine.

**What it is.**
- The namespace `$SYS/`. Only an identity listed in `acl.operator_ids`,
  authenticated by a TLS client certificate from an operational CA, subscribes
  to `$SYS/#` and publishes to `$SYS/console/in` and `$SYS/query/info`.
- The console runs four commands: `help`, `status`, `log level <level>` and
  `reboot`. No shell, no code from the operator, no data access, no change of
  configuration, no way to raise the log level above the build-time maximum.

**What stands in the way.**
1. *Role by certificate:* an operator id on a connection without an
   authenticated identity is an ordinary device; devices, services and
   bootstrap identities are refused `$SYS/` whatever their ACL patterns say,
   and the build rejects such patterns.
2. *Requests are not messages:* what an operator publishes is queued for the
   kernel (bounded), never routed, retained or stored; a will cannot name
   `$SYS/`; any other `$SYS/` topic is dropped, also for operators.
3. *Closed command set, bounded input:* one line of printable ASCII, 64
   bytes, no chaining; refusals are answered and logged.
4. *Rate limit:* 5 commands, then one per 2 s per shard, and the session's
   publish rate.
5. *Audit:* every command, accepted or refused, is logged with the identity
   and text whatever the log level.

**Residual risk.** A stolen operator certificate allows a reboot loop and a
read of the log (which never holds secrets or payloads). Revoke it through
the control channel; keep operator certificates short-lived and on the
operator's machine only. The console is on in every build; with an empty
`acl.operator_ids` nobody can use it.

## Plaintext MQTT for trusted networks (P1, ADR-229 to ADR-231)

A release image can open a second MQTT port, TCP 1883 by default, **without
TLS**, for devices that cannot do it (a small microcontroller, a legacy sensor, a
gateway on a wire the owner controls). It is **off by default**; nothing about the
TLS port changes when it is on or off. This section says what it gives up, when
that is acceptable, what it never gives, and where each claim is checked.

### What plaintext gives up

| Property | TLS port (8883) | Plaintext port (1883) |
|---|---|---|
| Confidentiality of messages | yes | **no**: anyone on the path reads every packet, including passwords |
| Integrity of messages | yes | **no**: anyone on the path can change, inject or drop packets |
| Authenticity of the broker | certificate | **none**: a client cannot tell the broker from an impostor on the path |
| Authenticity of the client | client certificate (mTLS) | password (sent in the clear), or nothing (`anonymous`), or its source address (`ip`) |
| Replay of a captured login | impossible | **possible**: the password is the credential |
| Revocation | registry, control channel, CRL | registry allowlist and `disallow` (the identity), no certificate |

None of that can be repaired by configuration: it is what "no TLS" means. The
design limits what a plaintext client can **do** and who can **reach** the port;
it cannot make the bytes private.

### When it is acceptable

- A private network the owner controls end to end: a wired segment, a dedicated
  VLAN, a VPN or a cloud private network between the broker and the devices,
  where nobody untrusted can attach a machine or sniff.
- Devices whose messages are not secret and whose commands cannot cause harm
  if forged (or whose ACL is narrow enough that a forged message cannot).
- As a migration step, with an `allow_from` as narrow as the devices' subnet.

It is **not** acceptable on a public address with a public `allow_from`, for
anything private, or where a forged command matters. The configuration check, the
builder and the boot report all say so (see below), and `allow_from_anywhere`
exists only so that opening the port to everyone is never an accident.

### What it never gets

- **No service, operator or control rights.** The broker gives every plaintext
  session the plaintext role, whatever its name is. The configuration check
  refuses a plaintext identity that is also an `acl.service_ids`,
  `acl.operator_ids` or `control.service_ids` entry. A plaintext client cannot
  publish control messages, read `$SYS` or `$urmqtt`, or reach the console
  (host tests `plaintext_role_rules` and `a_plaintext_client_never_holds_another_role_whatever_its_name`;
  smoke `no-sys-subscribe`, and the `$urmqtt` publish a plaintext client makes is
  dropped and counted, as the log line of `plaintext-password` shows).
- **No access to TLS sessions.** The session key is `$plain/<identity>/<client
  id>`; no TLS session or client id can collide with it (host test `a_plaintext_client_id_cannot_take_over_anything_else`; smoke
  `plaintext-client-id-cannot-take-over-a-tls-session`).
- **No stored sessions.** `clean_session = 0` is refused (CONNACK 5), so there is
  no session to read after the device and no offline queue to fill (smoke
  `stored-session-refused`).
- **No retained messages** unless `plaintext.retain = true` (smoke
  `retained-publish-not-retained`).
- **A narrower ACL than the devices'**: `plaintext.acl_publish` /
  `acl_subscribe`, by default `devices/{id}/#` and `devices/{id}/cmd/#`, where
  `{id}` is the identity (smoke `acl-publish-only-own-topics`,
  `acl-subscribe-only-own-commands`, `anonymous-acl`).
- **Smaller packets and a lower rate**: 1024 bytes and 5 publishes a second by
  default (smoke `packet-limit`, `publish-rate-limited`).
- **The registry applies.** With `registry.mode = "allowlist"` an identity must
  be on the list to log in (smoke `not-on-the-allowlist-refused`).

### Who can reach it, and what a refusal costs

1. **The allow-list is checked at the SYN.** `plaintext.allow_from` is a list of
   IPv4 networks and is **mandatory** (an empty list is a configuration error
   when the listener is on; `0.0.0.0/0` is refused and spelled
   `allow_from_anywhere = true`). An address outside it, an address that is
   locked out and an address at its connection limit get **no SYN-ACK**: the
   broker keeps no state for them, so a scan or a flood from outside the list
   costs one comparison per packet (smoke `plaintext-refused`,
   `refused-source-gets-no-answer`; host tests in `urmqtt-plain`).
2. **Failed logins lock the source address out** (`max_failed_auths_per_ip`
   failures in `lockout_s` seconds: 5 in 300 by default). A locked-out address
   gets no SYN-ACK either. The count is by address, not by user name, so nobody
   can lock a user out from elsewhere (smoke `plaintext-lockout`). A successful
   login does not clear the count (an account holder could otherwise guess other
   accounts' passwords between its own logins without end), and a CONNECT on a
   connection the address opened before its lock-out is refused unjudged
   (ADR-363, test `logins_between_failures_do_not_save_an_address_from_the_lockout`).
3. **Logins cost CPU and are admitted at a rate** (a password check is about
   25 ms of one core at the default 100 000 iterations under HVF on the test
   machine, an estimated 50 ms on a VPS vCPU; the rate is sized from a
   measurement at boot so admitted checks use at most half of each data core,
   ADR-267), through an admission of its own, so a flood of logins cannot take
   handshake capacity from TLS (smoke `tls-is-not-locked-out`, and the TLS
   scenarios run on the same VM in `plaintext-password`). A check runs in one
   go on a data core: that is why the count is capped at 200 000, below
   OWASP's 600 000 for PBKDF2-HMAC-SHA-256 (ADR-267).
4. **Whatever the reason, a refused login looks the same and takes the same
   time**: no credentials, unknown user and wrong password are all CONNACK 4 and
   exactly one password hash is computed on each path, at the dearest iteration
   count of all accounts even for a cheaper account's hash (ADR-364) (host tests
   `every_refusal_is_a_bad_login_with_one_code`,
   `the_work_does_not_depend_on_whether_the_user_exists` and
   `a_cheaper_account_takes_as_long_as_an_unknown_user` in `urmqtt-plain::auth`).

### Authentication modes

| Mode | Who a client is | What it proves | Use |
|---|---|---|---|
| `password` (default) | the user name, if the password matches the account's salted PBKDF2 hash | that the client knows the password, **which any sniffer learns** | the default; needs per-device accounts |
| `anonymous` | `anonymous_identity` (`lan`) | nothing | a closed segment where the allow-list is the only gate |
| `ip` | the identity of the longest matching `ip_identities` network | that the packet came from that address, which holds only while nobody can forge it | a segment with one network per device class |

Passwords are never stored: the image holds `pbkdf2-sha256$iterations$salt$key`
(ADR-231). The builder page hashes in the browser and keeps only the hash; the
command line reads the password from standard input. **An image is a file anyone
may copy, and its hashes allow offline guessing** at roughly GPU speed for
SHA-256: use long random passwords (the builder generates them: 20 characters
of a-zA-Z0-9, about 119 bits), not words. The iteration count (100 000 by
default, at most 200 000; `urmqtt-config hash-password --iterations N`) makes a
guess cost more, but no count the broker can afford per login rescues a word:
remember too that plaintext MQTT sends the password itself in the clear on
every CONNECT (ADR-267).

### Threat model entries (plaintext)

| Threat | Mitigation | Check |
|---|---|---|
| Sniffing messages or passwords on the path | None possible; limit where the port is reachable | documented; boot warning, builder risk dialog |
| Replaying a sniffed login | None possible (the password is the credential); lock-out limits only guessing | documented |
| Forging the broker (man in the middle) | None possible; clients cannot verify the broker | documented |
| Guessing passwords online | PBKDF2; lock-out per source address; login rate; uniform answer and time | `plaintext-lockout`; host tests |
| Scanning for the port from outside `allow_from` | No SYN-ACK, no state | `plaintext-refused` |
| Exhausting connections from one address | `max_connections_per_ip`, refused at the SYN | `per-address-connection-limit` |
| Exhausting connections from many allowed addresses | `max_connections`; TLS port has its own limits | `plaintext-limits` |
| Learning which user names exist | Same CONNACK and same work on every path | host tests |
| A plaintext client becoming a service, an operator or the control channel | Role is the plaintext role whatever the name; config check; `$SYS`/`$urmqtt` refused | host tests; `no-sys-subscribe` |
| Taking over a TLS device's session or reading a stored session | Separate session namespace; clean sessions only | `plaintext-client-id-cannot-take-over-a-tls-session`, `stored-session-refused` |
| A forged source address in `ip` mode | **Not mitigated**: the mode is documented as only as strong as the network | warning at boot |
| The port reachable from the internet by mistake | Mandatory allow-list, `allow_from_anywhere` spelled out, warnings at build and boot | config tests; boot report |
| A stolen image gives password hashes | Long random passwords; hashes are salted and iterated | documented (residual risk) |
| Parser attacks on the first packet | Same MQTT decoder as TLS (`mqtt_decode`), packet size limited to 1024 from the first byte | fuzz `mqtt_decode`, `broker_input`, `plain_input` |

### Operating it

`$SYS/broker/plaintext/*` (operator only) reports `enabled`, `port`, `auth`,
`allow_from`, `accounts`, `connections`, `accepted`, `refused/source`,
`refused/locked_out`, `refused/limit`, `refused/registry`, `refused/session`,
`auth_ok`, `auth_failed` and `lockouts`, and the JSON object of the info query (`$SYS/query/info`) and the status line
carry the same. The boot log carries one line with the port,
the mode, the allowed networks and every limit, and a warning when
`allow_from_anywhere` is set, when the mode is `anonymous` or `ip`, or when the
machine's own address is public. Accounts are changed by building a new image;
an identity can be cut off at once through the registry (`disallow` on the
signed control channel). Adding and removing accounts at run time is **not**
implemented (it would need a signed message type and a place to keep the hashes
across reboots) and is listed as later work.

## MQTT over secure WebSocket (ADR-272)

The `[websocket]` listener is off by default. When on it serves `wss://` only, on its own port, with the TLS
listener's certificate and key. What it adds to the attack surface is one HTTP request per connection and the
RFC 6455 framing, both in `urmqtt-ws` (no allocation, no reassembly; the MQTT bytes inside go to the broker's own
parser with its own limits).

| Threat | Mitigation | Check |
|---|---|---|
| Cross-site WebSocket hijacking (a page on another site opens a connection from the user's browser) | `websocket.origins`, exact origins; 403 for any other `Origin`; required with `auth = "password"`; with `mtls` only a browser holding a client certificate gets past TLS | `wss-wrong-origin-403`, `wss-origin-header-optional-but-checked`; host tests |
| A hostile page locking out its visitors' addresses | An origin refusal is not a failed login; only failed MQTT logins count toward the lock-out | ADR-272 |
| Slowloris on the upgrade | 4 KiB bound, `upgrade_timeout_s` from the accept (TLS included), the handshake timeout and in-flight caps on top | `wss-slowloris-upgrade-cut-at-the-deadline` |
| Request smuggling and header confusion | One request only; CRLF only, no folding, duplicates of the headers that matter refused, no body, no `Transfer-Encoding` | fuzz `ws_upgrade`; host tests |
| Memory sized by the client (frame or message length) | Streaming decoder, no reassembly; lengths checked at the header; 14 + 125 bytes of state | fuzz `ws_frames`; Kani; Autobahn 9.x |
| Compression oracles, decompression bombs | No extension is negotiated (permessage-deflate refused by omission) | Autobahn 12.x/13.x "unimplemented" (clean refusal) |
| Ping floods | Pongs only while the connection's output buffer has room; the TLS admission and per-address caps bound connections | ADR-272 |
| Guessing passwords online | PBKDF2; lock-out per source address; login rate at half a core; uniform answer and time | `wss-password-lockout`; host tests |
| A password login becoming a service, an operator or the control channel; reaching a certificate session | `Role::Web`, own ACL, `$ws/` namespace, clean only; config check refuses ids with other roles | broker tests; `wss-password-refusals-acl-and-clean-session` |
| A password on an unencrypted channel | No `ws://`; the password is checked inside TLS; the server-only TLS server issues no tickets | ADR-272; TLS test `a_server_only_session_has_no_client_identity` |

## The metrics endpoint (ADR-290 to ADR-294)

The `[metrics]` listener is off by default. When on it serves `GET /metrics` as plain HTTP/1.1 on its own port
(9100), to the networks in `metrics.allow_from` and nobody else. It adds one HTTP request per connection to the
attack surface, read by `urmqtt-http` (no allocation, fuzzed); the answer is made from the numbers `$SYS` reports.

| Threat | Mitigation | Check |
|---|---|---|
| Anyone scans or reads the port | the allow-list is required and has no "anywhere"; applied to the SYN, so a refused address gets no answer and costs no state | `metrics-outside-allow-from-gets-no-bytes`; config tests |
| The text leaks client data or lets a client add series | no label or value in any metric is chosen by a client; label names are a closed list; the series count depends on the core count and the configuration | `the_series_do_not_depend_on_the_traffic`, `rules_are_well_formed`; `metrics-prometheus-text-0.0.4` |
| The text tells an attacker the version and the load | accepted: the same numbers an operator gets; the allow-list is the control; narrow it to the monitoring host | threat model in ADR-290 |
| Reading or changing it on the path (plain HTTP) | accepted; scrape from inside a private network, or through a TLS-terminating proxy; mutual TLS on this port is not built (ADR-294) | ADR-290 |
| A forged source address inside the allowed network | not defended (the same limit as plaintext `auth = "ip"`); keep the allowed network small and filtered | the boot log says so |
| Slowloris, idle connections, a reader that never reads | the deadline from the accept (`request_timeout_s`), not extended by activity; the cut is counted | `metrics-slowloris-cut-at-the-deadline` |
| Many connections, many scrapes | connections per core and per address, 20 scrapes a second per core, the heap reserve; none of it takes a TLS handshake slot | `metrics-per-address-limit-opened`, `metrics-listener-counters` |
| Request smuggling and header confusion | one request, CRLF only, no folding, no body, no `Transfer-Encoding`, `Content-Length` once and 0; pipelined bytes are not read; no header is echoed | fuzz `http_request`; host tests; `metrics-refusals-404-405-505-400-431`, `metrics-pipelined-request-answered-once` |
| A scrape slows the data path | the rendering is 60 to 350 microseconds with four cores, runs once per scrape under the watchdog's handler budget, and the rate is capped | ADR-293 |

## Outbound connections and log shipping over TLS (NEXT-7, ADR-315 to ADR-319)

Until v0.6.0 the broker never opened a connection (ADR-033). With `observability.log_tls` set it opens one: TLS 1.3
to the log collector the image names. Nothing else can make it open a connection.

| Threat | Mitigation | Check |
|---|---|---|
| A device, a control message or any remote input makes the broker connect somewhere (server-side request forgery) | there is no such path: the destination, its name and its trust anchors are fields of the image's configuration; the TCP stack refuses an active open unless the kernel allowed it (core 0 only, only with a configured user), and refuses 0/8, 127/8, multicast, broadcast and our own address | `connect_refuses_what_it_must`; ADR-315 point 1 |
| Someone on the path or at the address impersonates the collector and reads the log | the certificate must chain to `log_tls_ca` (no other root store) and carry the configured DNS name or the address as an IP SAN, valid by the wall clock (none: no connection) | `outbound_client.rs`, `outbound_no_clock.rs`; smoke `logtls-rogue-collector` |
| A hostile or broken collector attacks the broker through its answers | they are parsed only as TCP (the stack's own code, fuzzed and modelled) and TLS (rustls, webpki), then discarded; an unfinished record is held up to 16 KiB + 261 bytes (six times that during the handshake, for a certificate chain of up to 64 KiB), received plaintext up to 16 KiB | fuzz `tcp_active`, `tls_client`; AUDIT.md §2, §6b |
| A slow or unreachable collector grows the heap or stalls the broker | the record queue is bounded (`log_tls_queue_kb`, oldest dropped and counted), the TLS and TCP buffers at 64 KiB, one connection, a 30 s deadline to be up, retries back off to 5 minutes; core 0 never waits for it | `RecordQueue` tests; `a_dead_link_ends_in_a_timeout_not_a_hang`; smoke `logtls` (collector restarted) |
| The log reveals secrets | the same lines as the console and UDP syslog: no keys, payloads or certificates (`fault-secrets`, `panic-secret`) | existing H8 scenarios |
| The log the operator relies on is not at the collector, and nothing says so (v0.6.0: with `log_tls` alone no record was shipped, F-B2-1; with either collector the first lines of the boot were lost) | the record ring is on for either collector, holds 512 records and is read by each collector with its own cursor from the first line of the boot; a loss by overwriting is said in the log and counted (ADR-400, ADR-401). Still at most once, and bounded: AUDIT.md §6b | `either_log_collector_keeps_records`, `log/tests/records.rs`; smoke `logtls`, `logtls-only`, `logtls-udp-only` (every console line at the collector, under QEMU) |
| Predictable ports or sequence numbers let an off-path attacker inject into the connection | RFC 6528 ISN (keyed SipHash plus a 4 µs clock), a keyed random ephemeral port, the RFC 5961 checks of the server side, TLS above | `initial_sequence_numbers_are_keyed_and_move_with_the_clock`, `ephemeral_ports_avoid_listeners_reserved_ports_and_used_tuples` |
| The firewall must now allow egress | one destination and port, from 49152–65535 (DEPLOY.md) | — |

## The export bridge (NEXT-8, ADR-430 to ADR-434)

With `bridge.upstream` set the broker **starts a connection to another system and holds a credential for it**:
it forwards the messages its clients publish on `bridge.topics` to one upstream MQTT broker over TLS 1.3 (MQTT
3.1.1; a client certificate and/or a user name and password). Off by default. Export only: the bridge subscribes
to nothing, and no message comes from the upstream into this broker. This is the second user of the outbound
client; the threats of the section above (request forgery, impersonation of the peer, hostile answers, a slow
peer, port and sequence prediction) apply to it with the same mitigations. What the bridge adds:

| Threat | Mitigation | Check |
|---|---|---|
| **Data leaves the deployment.** Messages on `bridge.topics` are readable by the upstream and whoever controls it | it is the owner's decision, written in the image: the filters are exact configuration (at most 16), `$`-topics are never exported, and `urmqtt-config pack`, `show` and `verify` print one line that says what leaves and where to; the boot log says it too. Nothing at run time (no control message, no `$SYS` command, no client) can add a filter or change the destination | `the_bridge_packs_into_format_24_and_is_shown`; `the_bridge_tap_takes_accepted_publishes_that_match`, `the_bridge_tap_never_takes_sys_topics`; smoke `bridge-main` (a topic outside the filters does not arrive) |
| A device chooses what is exported | by design a device with publish rights on an exported topic puts messages on it. The ACL decides who that is; a message the ACL or the rate limit refused is never exported. A device cannot export another device's topics, and cannot reach topics outside the filters | `the_bridge_tap_takes_accepted_publishes_that_match` (a publish outside the ACL is not taken) |
| Someone impersonates the upstream and collects the messages **and the credentials** | the upstream's certificate must chain to `bridge.ca` (no other root store) for `bridge.name` or the address, valid by the wall clock, **before** the CONNECT with the user name and password is written and before the client certificate is shown | `outbound_client.rs` (`the_client_certificate_is_not_shown_to_an_unverified_server`); smoke `bridge-refused`: an upstream with a certificate from another CA gets a ClientHello and nothing else |
| **The image holds a credential for another system** (the client key, the password) | not encrypted in the image: like the server key, they are as secret as the image, and whoever has the image can connect to the upstream as the bridge. They are never logged, never part of a `$SYS` topic, a metric label or `show`'s output (the smoke scenario searches the serial log for the password). The password comes from a file, so the TOML can be shared without it. **What limits the damage is the upstream's ACL**: give the bridge's account the right to publish under its prefix and nothing else, no subscription rights, its own client id | CLI test (password and key not shown); smoke (`NOT:` the password in the log); OPERATE.md "Export bridge" has the Mosquitto ACL |
| A hostile or compromised upstream attacks the broker through its answers | after TLS it may send CONNACK, PUBACK for an id in flight, and PINGRESP: four bytes at most each, read through a four-byte buffer. A PUBLISH, a SUBACK, a longer packet, a PUBACK nobody waits for, a second CONNACK, data before the CONNECT: each ends the connection, is counted and logged, and the reconnect backs off to 5 minutes. It cannot make the broker publish, subscribe, allocate or open another connection | `urmqtt-bridge` fault table (26 inputs) and property test; fuzz `bridge_upstream`; AUDIT.md §2, §6b |
| A stalled, slow or absent upstream grows the heap or stalls the broker | the queue is bounded in messages and in bytes (`bridge.queue_messages`, `bridge.queue_kb`, at most an eighth of the heap), what travels between the cores is bounded by the same number, the link holds 64 KiB; what does not fit is dropped and counted by reason. No publisher is ever slowed down for the bridge. A silent upstream is cut after two keep-alive intervals, an unanswered PUBLISH after `max(2 × keepalive, 20 s)` | queue tests, property test, fuzz; smoke `bridge-stalled-upstream-bounded` (4 MiB published at a 64 KiB queue with the upstream stopped: the heap grows by less than 1 MiB) |
| The upstream refuses the credentials, forever | a refusal (CONNACK 1 to 5) ends the connection and counts as a failed attempt: the retries back off to one per 5 minutes, each with a log line that says the return code | smoke `bridge-wrong-password-refused` |
| A message loop between this broker and the upstream floods both | export only, so the bridge alone cannot loop. Against a second path back in: the prefix guard (a topic that already carries `bridge.prefix` is not exported), the identity guard (`bridge.ignore_from`), and the upstream may not be the broker's own static address. Each is counted | `the_bridge_tap_holds_back_what_its_loop_guards_name`; smoke `bridge-main` |
| Duplicates or losses surprise the receiver | stated, not hidden: QoS 1 is at least once (a message may arrive twice after a reconnect, with DUP), QoS 0 at most once, and the queue is memory (a reboot loses it); every drop is counted | ADR-431 point 7; `urmqtt-bridge` tests of the resend |
| The firewall must now allow egress to the upstream | one destination and port, from 49152–65535 (DEPLOY.md) | — |

**What an attacker gains, by position.** On the path: nothing readable (TLS 1.3), and the ability to cut the
connection (the queue fills, messages are dropped and counted). At the upstream, or with its key: every exported
message, and the ability to refuse or stall; nothing inside this broker. With the image: the bridge's credential
for the upstream (and everything else the image holds). As a device here: what its ACL allows, some of which the
owner chose to export.

## The public demo broker (D1)

D1 (docs/PLAN.md, docs/DEPLOY.md section 11) is a urMQTT that **anyone on the internet may use**, so that people can try it
without installing anything. It is built, tested locally and **not deployed**. It is a toy; this section says what it exposes and
why that is acceptable.

**What is public, on purpose.** The private key of the demo *client* CA is in the download (`ca.key`): anyone can mint a client
certificate, so mutual TLS authenticates nobody here. The broker's own certificate comes from a *different* CA whose key is
deleted after signing, so a client that trusts `server-ca.pem` still talks to the real demo broker. Anyone can read `demo/<any
id>/#` for an id they mint, and the browser page shares one identity (`web`) between all visitors. The CA, certificates and ids
are generated for this deployment and must never be reused.

**What keeps it harmless** is configuration, not secrecy: `acl.device_*` = `demo/{id}/#` and no `service_ids`, `operator_ids` or
`control.service_ids` (a certificate that claims the name `operator` or `backend` gets `demo/operator/#`, nothing more), no
retained messages (`max_retained_per_device = 0`, `plaintext.retain = false`), no stored sessions, small limits (1 KiB packets, 4
subscriptions, 5 publishes a second, 60 plaintext connections and 400 per data core), live mode (nothing is written anywhere) and a
reboot as the reset.

| Threat | Mitigation | Check |
|---|---|---|
| Anyone mints a certificate and claims an operator, service or control identity | No such ids are configured; the role comes from the configuration, not from the name | `minted-operator-certificate-has-no-operator-rights`, `minted-backend-certificate-has-no-service-rights` (`scripts/demo-scenarios.py`) |
| Reading or writing another id's topics, `#`, `$SYS`, `$urmqtt` | ACL `demo/{id}/#`; refusals are SUBACK 0x80 | `tls-subscribe-elsewhere-refused`, `tls-publish-to-another-id-dropped`, `plaintext-subscribe-only-demo-web`, `plaintext-publish-only-demo-web` |
| **The bridge as an open relay** to the plaintext listener, or to other hosts | The upstream is one configured `host:port`, never taken from the request; the firewall and `plaintext.allow_from` accept only the bridge host (any other source gets no SYN-ACK); the first message of a session must be an MQTT CONNECT, so it is not a general TCP relay; an Origin allow-list | bridge tests `test_only_an_mqtt_connect_may_start_a_session`, `test_requests_that_are_refused`; smoke `plaintext-refused` (P1) |
| A page on another site uses the bridge | `Origin` must be on the allow-list (browsers always send it); a non-browser can fake it, so the limits below carry the load | `test_requests_that_are_refused` |
| Connection or bandwidth exhaustion through the bridge | Per-address (4) and total (50) caps, 20 new connections a minute per address, 1 KiB messages, per-connection token buckets, idle (120 s) and lifetime (1 h) limits, head and frame deadlines, container memory, pid and CPU limits | `test_per_address_and_total_caps`, `test_rate_limit_closes_a_flooding_connection`, `test_idle_timeout_and_pings_keep_a_connection_alive`, `test_a_frame_that_stalls_is_closed` |
| One visitor using up the broker's plaintext connections | The bridge's total (50) is below the broker's (60); per-address caps use the real client address from Caddy's `X-Forwarded-For`, trusted only from loopback and the container network | `test_client_address_is_the_peer_or_a_trusted_proxies_last_xff_entry` |
| Spoofing the client address with `X-Forwarded-For` | Used only when the peer is a trusted proxy, and only its last entry | `test_xff_from_an_untrusted_peer_cannot_dodge_the_cap` |
| Reflection and amplification | The bridge sends the browser only what the broker delivers; the broker's publish rate (5/s per session), 1 KiB packets and 4 subscriptions bound it; there is no UDP and no request-triggered outbound connection except the fixed upstream | design; `plaintext-publish-rate-limited` |
| Filling storage | Impossible: live mode has no disk. RAM is bounded by `storage.ram_percent`, the connection and subscription caps and `memory.min_free_mb` (new connections are refused below it); retained messages are not kept at all | boot line `EPHEMERAL`; `tls-retained-not-kept`, `plaintext-retained-not-kept` |
| Stored XSS: a visitor publishes markup that other visitors' pages render | The page shows every message as text (`textContent`), no `innerHTML`, no eval, no third-party script; the test publishes markup and checks it stays inert | `what other clients publish is shown as text, never as HTML`, `the page has no third-party script...` |
| Tracking visitors | No analytics script on the page, no cookies, nothing in browser storage; the bridge logs no addresses by default; the broker sees only the bridge's address | page tests, `test_payloads_and_addresses_are_not_logged` |
| Two people use `web` or `demo-001` at once | One connection per client id: the newer takes over the older. A nuisance, not a breach | by design, said on the page |
| Abuse (spam, illegal content) on a public broker | Small limits and no storage reduce it; the owner can take the demo down at once (DEPLOY section 11); messages are not logged, so there is no moderation | accepted |
| A flaw in the broker is now reachable by anyone | The demo runs the release image on a **separate machine** and address, so a compromise is not the production broker | operational (DEPLOY section 11, "Decide first") |

**Not covered.** The deployment (firewall, DNS, Caddy, the container image build) has not been exercised: the tests ran against
local processes and a QEMU VM on loopback. The demo image was booted on aarch64 only; the VPS is x86_64.

## Installer entry (S1b)

Written with the implementation. The ISO's boot menu has a second entry,
"Install urMQTT on this machine's disk". It boots the same hash-pinned kernel
with the command-line word `install` and the ESP as a hash-pinned module, and
writes the raw boot image onto the machine's disk.

- **What it can do:**
  - erase exactly one disk (the only writable disk large enough that is not
    the installation medium) and write the release image onto it;
  - with several candidates it refuses and writes nothing.
- **Who can trigger it:** anyone at the console of a machine booting the ISO
  (keyboard at the Limine menu), or who can set the VM's boot medium. That
  attacker already has physical or hypervisor access and could erase the
  disk anyway.
- **Mitigations:**
  - the menu editor is off;
  - the kernel and the image are pinned by blake2b in the menu file
    (`hash_mismatch_panic`), and the menu file itself is enrolled into the
    loaders (H8, ADR-250), so a word cannot be added to an entry, nor an entry
    to the menu, without the loader refusing to start;
  - the target, its size and a warning are on screen, followed by a 30 s
    countdown during which a power-off cancels; dev tests may shorten it,
    production cannot;
  - the write leaves a non-booting disk if interrupted, never a half-new one
    that boots (host test `an_interrupted_install_never_boots_and_can_be_redone`,
    smoke `install-crash`);
  - the result is verified by reading it back.
- **Production command line:** ignored, except three exact words: `install`
  (ADR-052), `live` (ADR-054) and `diag` (ADR-063); tests
  `production_honours_install_and_nothing_else`, `..._live_...`, `..._diag_...`.
  (SECURITY-PLAN H8 said "exactly one word, `install`"; the later entries added
  the other two, and only `install` writes to a disk.) Without the installation
  module, `install` only prints a message and powers off, and writes nothing.
- **Entry rules, tested (H8, ADR-253, `SMOKE_ONLY=install-rules`, on aarch64
  UEFI, x86_64 UEFI and x86_64 BIOS, each with a blank disk whose bytes must
  be unchanged afterwards):** a word added to an entry's command line is
  refused by the loader; the same edit in an image without the enrolled hash
  gives the kernel `install` and, with no module, "no installation image" and no
  write; a changed installation image is refused by the loader before the kernel
  runs.
- **Entry rules, not enforced (accepted):**
  - the kernel does not check the module's hash itself; the loader does, so the
    rule depends on the loader that the firmware starts (without Secure Boot,
    whoever can replace the loader on the boot medium controls this too);
  - the installed disk's `limine.conf` has no `install` entry and, unless the image is
    sealed (signed for Secure Boot, ADR-320), its module has no hash (ADR-217), so a person
    with write access to the ESP can replace the configuration module; the enrollment
    (ADR-250) is what stops the *configuration file* edit there, and under Secure Boot
    with a sealed image the loader's signature covers all of it;
  - an installer started from a sealed image writes only the configuration that image is
    sealed to (anything else is refused before the first write: `install: the installation
    image is sealed for Secure Boot to another configuration`).
- **Residual risk:** the installer erases the previous data partition. There
  is no "keep data" mode yet; an offline kernel update keeps data
  (`urmqtt-disk update-boot`).

## Configured images: what is attested (C1, ADR-219)

A released image has a published hash and a minisign signature over
`SHA256SUMS`. An image you configure with `urmqtt-config pack` (or the builder
page) is different bytes by construction, so **it has no official hash**. What
is attested, and by what:

- **The template** (kernels, loader, installer, the empty configuration): its
  SHA-256 in `SHA256SUMS`, signed. Check it before you configure it. Limine
  still verifies each kernel against the blake2b pinned in the menu
  (`hash_mismatch_panic`) at every boot; the tool changes neither the kernels
  nor their hashes.
- **The configuration**: its **fingerprint**, the SHA-256 of the canonical blob
  (limits, ACLs, network, certificates, keys, trust anchors, control key; each
  field in one form only, so one configuration has one fingerprint). The tool
  prints it, `urmqtt-config show IMAGE` prints it again from the image, and the
  kernel prints it at every boot together with whether and by whom it is signed.
  Compare them: that is how you know the machine runs the configuration you made.
- **The slot** is also protected against corruption: the blob's fingerprint is
  checked by the kernel, the menus pin the slot by blake2b (the bootloader stops
  on a mismatch).
- **Optional signature.** `pack --sign KEY.pem` attaches an Ed25519 signature
  over the fingerprint, together with the signer's public key; the kernel
  verifies it and prints an 8-byte id of the signer's key
  (`signed by key 1b3c...`; the first 8 bytes of the domain-separated SHA-256
  that `urmqtt-config show` prints for the same key). Default **off**. The image names no expected signer
  (a customer-configurable image has nowhere to pin one), so a valid signature
  proves only that the blob was not changed after the holder of that key signed
  it; compare the printed key id with the one your key has (`urmqtt-config show`
  prints it). Anyone who can write the ISO can replace the blob *and* the
  signature. Making signing mandatory would need an expected-key pin in the
  image, which is an operator decision (planned with the builder page).
- **What a patched image does not protect against:** whoever can write the
  image can replace the configuration, including the trust anchors and the
  control key; the fingerprint on the console is the check. The installed disk's
  `limine.conf` lists the configuration module without a hash because its ESP is
  writable by anyone with disk access anyway.
- **Fail closed.** The kernel refuses a configuration it does not understand or
  that fails a check (unknown or duplicate field, value out of range, wrong
  format version, bad fingerprint or signature) with the key and reason on the
  console. A release kernel also refuses `env = "dev"`, a plaintext port and the
  other development options (the durability shortcuts): they are impossible
  outside the dev environment. Without a server certificate, its key and an
  operational CA the kernel does not serve, whatever else the slot says.
- **Where keys go:** the tool reads and writes local files only. The server
  private key is in the slot of every image made from it, in the clear (as it
  was when it was compiled in).

### TLS off: plain MQTT only (ADR-233)

`network.mqtt_tls_port = 0` with `plaintext.enabled = true` serves **only** plain MQTT. What that means, honestly: nothing is encrypted and nobody on the path is authenticated beyond the login mode you chose; there are **no operator, service or control rights at all** (they are certificate identities over mutual TLS, so there is no way to read the counters, send control messages or reach `$SYS`), and no console; a device is whoever the plaintext login says (an account, one shared identity, or its network address), and only addresses in `plaintext.allow_from` get an answer. The builder says this beside the checkbox and asks again before building. Use it on a segment you control or behind a VPN; with both listeners on, TLS keeps all of its rights.

### The builder page (C1e and C1g, ADR-225 to ADR-228)

The page at aldo.tech (Products, urMQTT builder) does what `urmqtt-config pack
--iso` does, in the browser, with the same Rust code compiled to WebAssembly.
What that gives you and what it does not:

- **Same bytes.** The page and the tool produce identical images and the same
  problem messages for the same input; `make check` builds one configuration
  both ways in a headless browser and compares the files.
- **The release is checked in the browser, against a key built into the page.**
  The page downloads `SHA256SUMS` and `SHA256SUMS.minisig` from the mirror on
  the same site and verifies the signature with the key the signature names,
  from the key ring built into the page (`keys/release-keys.json`: the release
  key `minisign.pub` for releases after v0.4.1, the former test key
  `9229E05252D01F8E` for v0.1.0 to v0.4.1 only; the key ids are shown on the
  page, compare them with SECURITY.md), then the template's SHA-256 against the
  signed sums. A signature by a key the page does not know, or by a key outside
  its range of tags, is a failed check. **The former test key is considered
  compromised** from the day the release key exists (its secret was a
  passwordless CI secret); it is accepted only for the six releases it signed,
  and for each only the `SHA256SUMS` whose SHA-256 the key ring pins, so a
  forged file signed with it is refused (docs/RELEASE.md section 9). The signed
  trusted comment (`urMQTT vX.Y.Z release <commit>`) must name the tag the
  mirror lists the release under: a genuinely signed older release offered as a
  newer one is a failed check (ADR-365). `urmqtt-config check-release` applies
  the same rules (`--keyring` with `--tag`; with `--pubkey`, the ring built into
  the tool and the tag of the trusted comment, ADR-366). The mirror is **not** a
  trust anchor: a modified template or sums file fails the check, and a failed
  check blocks the build unless you override it in a dialog that says what is
  wrong. A release the mirror cannot verify is not offered at all. **The tag is
  the signed one:** the signature's trusted comment (`urMQTT vX.Y.Z release
  <commit>`) must name the tag the mirror lists the release under, so the
  correctly signed files of an older release cannot be offered, labelled and
  named as a newer one (ADR-381; the mirror and `urmqtt-config check-release
  --keyring --tag` check the same). The release's "GitHub" and "attestations"
  links from the mirror's list are shown only when they are that release's pages
  on github.com (ADR-383).
- **Where the release key is.** Only in the Release workflow's `sign` job, in
  the GitHub environment `release` (a required reviewer, `v*` tags only). That
  job builds nothing: the `build` job, which runs third-party build code, holds
  no secret and no write permission and refuses a tag whose commit is not on
  `main`, and the job that publishes and attests builds nothing either; the key
  reaches minisign through a pipe, never a file (ADR-380,
  `scripts/check-release-workflow.py` in CI).
- **What leaves the browser.** Only plain GET requests to the page's own site,
  for the release list and the release files. Certificates, private keys, the
  optional signing key, the settings and the finished ISO are never sent
  anywhere (the page's `Content-Security-Policy` is `connect-src 'self'`, there
  is no third-party script and no tracking; a browser test fails if any request
  carries key material). The address bar holds the changed settings and
  `sessionStorage` the public certificates and the control public key, so that a
  reload does not lose the form; **a private key is held in memory only** and
  must be chosen again after a reload, unless you save an **encrypted project**
  (NOW-16, ADR-300): the whole form with the private key, the accounts and the
  signing key is sealed in the browser with your passphrase (PBKDF2-HMAC-SHA-256,
  600 000 rounds, AES-256-GCM, a new salt and nonce each time, the header
  authenticated) into a `*.urmqtt-project` file, or into one encrypted copy in
  the browser's storage that you ask for and can delete. The passphrase is never
  stored and a lost one cannot be recovered. *Wipe secrets from memory* drops the
  key, the accounts and the built image from the page, but JavaScript cannot
  overwrite a string, so close the tab afterwards. The file is as sensitive as the
  keys in it, and as strong as the passphrase: it can be attacked offline by
  anyone who gets it.
- **What you still trust.** The page is code that handles your private key and
  it is delivered by aldo.tech each time you open it: whoever can change what
  that site serves could serve a page that sends the key away. The page cannot
  protect you from that, and a browser cannot prove which build of the page it
  is running. If that is a risk for your keys, build the image offline with
  `urmqtt-config pack` from a checked-out and verified release (same bytes,
  nothing leaves your machine), or use the page only with a certificate whose
  key you can replace. The kernel's checks at boot (fingerprint, optional
  signature, release rules) and the fingerprint comparison detect a changed
  *configuration*, not a leaked *key*.
- **The emulator (C1g) is optional and separate.** Nothing of it is fetched
  until you click its button and then *Start*; it is QEMU compiled to
  WebAssembly (GPL-2.0, files of its own under `emulator/<version>/` on the same
  site, with the source offer and the change we made to it next to them), runs in
  a worker of your browser and **has no network**: it cannot reach anything and
  nothing can reach it. The image you built is handed to it in memory and is
  never sent anywhere; closing the dialog ends the worker. It is code from
  another project at a pinned commit and its sums are checked when the files are
  made, not in your browser. What it shows says nothing about the broker's
  performance (ADR-228).

## Mitigations

### Code execution

- Rust everywhere except vendored SQLite and Limine. `forbid(unsafe_code)` in
  `mqtt`, `broker`, `timer-wheel` and `config`; elsewhere `unsafe` is confined
  to `arch`, `mm`, `pci`, `virtio`, `store` (FFI) and minimal kernel glue, each
  block with a `// SAFETY:` comment (lint-enforced).
- No panics on input: clippy denies `unwrap`, `expect`, indexing and `panic!` in
  data-path crates; fuzzing checks it.
- W^X with locked page tables, guard pages, PAC and BTI when the CPU has them,
  no dynamic code (smoke: `wx-write-text`, `wx-exec-heap`, `stack-overflow`,
  `pac-forgery`, `bti-violation`, `null-deref`).
- Exploit mitigations (H4, ADR-170 to ADR-176): the heap poisons what it frees,
  refuses double and invalid frees, hides its free lists behind a per-boot key
  and puts a canary behind large allocations; secrets live in a key slab that
  wipes on free; every function with an array or a taken address has a stack
  canary (Rust and SQLite) from the CSPRNG; the kernel image (both
  architectures) and every region of the address space get a random place at
  every boot, and logs show bit counts, never addresses; a production fault or
  panic report has no register, memory or formatted message; on aarch64 with
  FEAT_MTE2 heap allocations are tagged. The test hooks are compiled out of
  production images (`scripts/check-prod-hooks.sh`). Smoke: `SMOKE_ONLY=hardening`.
- SQLite: statements are fixed at compile time; defensive mode on; extensions
  and ATTACH compiled out. There is no network-reachable SQL. SQLite does not
  run in the kernel (H6): see "The database worker" below.

### The database worker (H6, ADR-210 to ADR-212)

SQLite parses a database, WAL and journal read from the volume, which an
attacker with write access to the disk image controls. It is 254k lines of C.
It therefore runs as an unprivileged program: EL0 on aarch64, ring 3 on
x86_64, in an address space of its own, called synchronously by the kernel
and talking to it through twelve checked VFS system calls (and `exit`) and one shared window.

**What is isolated.** A memory-safety bug in SQLite, in its libc shims or in
the worker's dispatcher can: corrupt the worker's own memory; return wrong
data; read and write the database, WAL, journal and an attached backup slot
(and nothing else on the disk: files are numbers 0 to 3, offsets and lengths
are checked, the disk layer bounds every access to the file's region); make
the worker fault, loop or burn its 30 s budget. It cannot: read or write
kernel memory, TLS and ticket keys, the CSPRNG, or another core's data (not
mapped; `PAN` or `SMAP` and the page tables hold, and the kernel never
dereferences an address the worker supplies); execute kernel code or inject
code (W^X; user pages are never kernel-executable: `PXN` or `SMEP`); touch a
device or MMIO; make any system call but those and `exit`. Every way of
misbehaving that the smoke test `worker-contain` tries (kernel read, write
and jump, a privileged instruction, a write to its own code, a jump into its
data, a null read, an endless loop) ends in a failed call and a restart, the
kernel word it tried to overwrite is intact, and the test asserts that
`PAN` or `SMEP`+`SMAP` is on. `worker-fault` does the same on the real store
path: committed rows survive, the open transaction is lost like after a
power cut, and the broker goes on.

**What is not.**

1. *The kernel trusts what the worker returns, after validating its shape.*
   A compromised worker can make the broker see wrong data (retained
   messages, sessions, the revocation list and the allow-list it reads at
   boot) and can write garbage to its files. A worker that returns an empty
   revocation list un-revokes certificates. This is what a crafted volume
   could already do through SQLite's own parsing; the split stops it from
   becoming a kernel compromise, not from being a wrong answer.
2. *Same CPU, no page-table isolation of the kernel half.* The worker runs on
   the DB core between its other duties and the kernel's mappings are present
   while it runs (no KPTI). Meltdown-class and Spectre-class leaks from the
   worker to kernel memory are not prevented by this change; KVM guests on
   current hosts get the host's mitigations, and no claim is made.
3. *Denial of service of the storage path* is possible within the budget: a
   worker that faults at every start is restarted at most five times in a
   minute, then given up on (storage unavailable until the next boot, the
   broker serves from memory and says so).
4. *Pointer authentication keys* are shared by EL0 and EL1 on aarch64. The
   worker is built with BTI but without pointer authentication, and a
   compromised worker can use `PACIA` as a signing oracle with the kernel's
   key for any pointer and modifier it chooses; it can see neither the key
   nor any kernel stack value.
5. *NMI on x86_64* arriving in the two instructions between a ring-3 entry's
   privilege test and `swapgs` would run with the wrong `GS`. The kernel
   enables no NMI source and QEMU raises none.
6. *Not fuzzed.* The protocol decoders have host tests; the worker is not fuzzed
   (H5's SQLite fuzzing target is still open, gap H0-W8).

### Authentication and authorisation

- TLS 1.3 only, mutual TLS against the embedded trust anchors, the client id
  must equal the certificate's device id (smoke: `mqtt-tls`).
- **The identity is unambiguous (ADR-360):** a subject with more than one CN, or
  a CN that is not a UTF8String or PrintableString, has no identity, and nor has
  a SAN with more than one `urn:urmqtt:` URI; `scripts/pki.sh sign-csr` builds
  the subject itself and never copies a CSR's (test
  `a_subject_with_two_cns_or_a_cn_of_another_string_type_has_no_identity`,
  `scripts/test-pki.sh`).
- **Trust anchors by role (H1, ADR-049):**
  - Operational CAs give device and service rights. Two side by side allow
    rotation with overlap (smoke `ca-rotation`).
  - Bootstrap CAs give only `provision/{id}/#`, in a separate session
    namespace and never persistently (broker tests; smoke `bootstrap-role`).
  - A resumed session re-verifies its chain against the current anchors (test
    `trust_roles_and_ca_rotation`).
- Revocation by serial, checked in memory at every full handshake **and at
  every resumption** (M16: a ticket issued before a revocation does not resume
  after it; test `revoked_device_cannot_resume`).
- **Since H1, revocations also change at runtime:** signed control messages
  close the live connections of a revoked certificate within milliseconds
  (smoke `control-revoke-live`) and survive reboots (smoke `control-persist`).
  An MQTT 5.0 client is told DISCONNECT 0x98 first by the core that holds its
  session; the connection is cut after 1 s whatever happens (ADR-275, test
  `a_revoked_or_disallowed_connection_is_told_0x98_before_the_close`).
- **Registry (H1):** `registry.mode = "allowlist"` refuses unknown device
  identities after the handshake (smoke `registry-allowlist`).
- **Time (H7 lower bound, ADR-050):** a clock before the image's build time is
  treated as unknown, and certificate checks then refuse (smoke
  `time-before-build`).
- **Expiry safety (H1):** the build fails for a server certificate or trust
  anchor that is about to expire (test `expiry_build_check`). At runtime there
  is a gauge and warnings at 60, 30, 7 and 1 days.
- ACL in the image's configuration, evaluated without the database: by default a device may
  publish to `devices/{id}/#` and subscribe to `devices/{id}/cmd/#`.
- **Shared subscriptions (ADR-275)** cannot carry a message across roles: a
  group is (role class, group name, filter), so a device, a service, an
  operator, a bootstrap identity, a plaintext and a WebSocket login that use
  the same `$share/{group}/{filter}` are in different groups. The ACL judges
  the filter after `$share/{group}/` with the subscriber's own subscribe rules
  (the group name is not a topic), and every member gets only what its own
  subscription would give it (tests
  `the_acl_judges_the_filter_inside_the_share_and_groups_never_cross_roles`,
  the `shared_model` proptest, the `broker_acl` oracle with shares).
- **Enhanced authentication (MQTT 5.0 AUTH) is refused** (ADR-275): a CONNECT
  with an Authentication Method gets CONNACK 0x8C, an AUTH packet after the
  CONNECT DISCONNECT 0x82, an AUTH as the first packet is closed unanswered.
  Identity comes from the certificate or a plaintext/WebSocket account only.
- `network.mqtt_plain_port` (the development plaintext port, which takes the
  identity from the client id) can only exist in the `dev` environment; the build
  rejects it elsewhere (smoke `release-kernel-refuses-plaintext-port`). A release
  image gets plaintext MQTT only through the `[plaintext]` section (P1), which is
  off by default and has its own allow-list, logins and limits: see
  [Plaintext MQTT for trusted networks](#plaintext-mqtt-for-trusted-networks-p1-adr-229-to-adr-231).

### Denial of service

Every resource is bounded. What happens at the limit is part of the design:

| Resource | Limit (configuration) | At the limit |
|---|---|---|
| Half-open connections | none kept: SYN cookies always | — |
| RSTs to unknown connections | 200/s | not sent |
| ICMP echo replies | 100/s | not sent |
| New TLS handshakes per core | `limits.handshakes_per_core_per_sec` | SYN dropped without an answer, or refused (RST) at the ACK, before any crypto (ADR-080) |
| Handshakes in flight per core | `limits.max_handshakes_in_flight_per_core` | SYN dropped, or refused at the ACK; a flow refused at the ACK is remembered for 1 s and not admitted again by its next segment |
| … of those from one source address | `limits.max_handshakes_in_flight_per_ip` | refused (an unauthenticated peer cannot take every slot) |
| Established TLS connections from one source address (ADR-280) | `limits.max_connections_per_ip` (1024, 0: off), one table for all cores | SYN dropped without an answer before any handshake work, or RST at the final ACK; `established-flood` in `tools/attack`, smoke `conn-limit`, fuzz `source_limit` |
| IPv6 extension headers (ADR-330) | at most 4 headers and 256 bytes, 32 options per header; fragments dropped | dropped and counted (`net/ipv6/ext_headers`, `fragments`) |
| Neighbour Discovery (ADR-331) | 32 neighbours per core; 8 prefixes per RA, one global address; 100 answers/s; one solicitation per unknown next hop per second | further input is ignored or counted (`prefixes_ignored`, `nd_limited`) |
| Plaintext SYNs from outside `plaintext.allow_from` | `plaintext.allow_from` (mandatory) | no SYN-ACK, no state (P1) |
| Plaintext connections | `plaintext.max_connections`, `plaintext.max_connections_per_ip` | SYN dropped without an answer, or refused at the ACK |
| Failed plaintext logins from one address | `plaintext.max_failed_auths_per_ip` in `plaintext.lockout_s` | the address gets no SYN-ACK for `lockout_s` |
| Password checks (CPU) | their own admission rate, sized from a boot-time measurement | SYN dropped before any hashing; TLS admission untouched |
| Time to finish a handshake (and, on the dev and plaintext ports, CONNECT) | 10 s (3 s while three quarters of the in-flight limit are taken) | connection aborted |
| Time from the end of the handshake (WebSocket: the upgrade) to CONNECT | 60 s, not extended by partial input (ADR-362; before v0.6.1 there was none) | connection closed |
| Time to finish a close the broker started (refused handshake, CONNECT or upgrade, metrics answer, keepalive or protocol close), ADR-355 | 5 s (fixed); in TCP, a closed connection whose peer keeps its window shut is given up after the retransmission bound (8 probes, about 4 minutes) | connection reset (RST), counted in the log (`tcp: N close(s) not finished within 5000 ms reset`); smoke `attack-zero-window-close` |
| Free heap | `memory.min_free_mb` | new connections refused (smoke: `storm`) |
| DB core backlog | 16 384 requests | new connections refused; registry updates skipped beyond 4 096 |
| Connections per core | `limits.max_connections_per_core` | refused |
| Packet size, topic length and levels, client id, topics per packet | `limits.*` | protocol error, connection closed |
| Subscriptions per session | `limits.max_subscriptions_per_session` | SUBACK failure |
| Shared-subscription groups per data core, members per group | `limits.max_shared_groups`, `limits.max_shared_group_members` (1024 each; ADR-275) | SUBACK 0x97 (3.1.1: 0x80), counted (`shared/joins/refused`) |
| MQTT 5.0 topic-alias table per connection | `mqtt5.topic_alias_maximum` × (16 + `limits.max_topic_len`) bytes, 2 720 B by default | alias refused (DISCONNECT 0x94); counted in the heap statistics (`memory/topic_aliases`) and seen by the free-heap admission |
| QoS 1 and 2 in flight, offline queue | `limits.max_inflight_qos1` (at most 65 535, the packet ids; ADR-377), `limits.max_queued_per_offline_session` | queued; beyond the queue, new messages are dropped and counted |
| QoS 2 ids awaiting PUBREL | `max(limits.max_inflight_qos1, 64)` per session (ADR-271) | one more closes the connection, counted (`messages/qos2/inbound_full`) |
| Publish rate per device | `limits.publish_rate_per_device` | dropped and counted |
| Output buffered per connection | 32 KiB for deliveries; the broker's own answers (CONNACK, PINGRESP, acknowledgements, SUBACK) up to 32 KiB + `limits.max_packet_size` + 4 KiB (ADR-375) | QoS 0 dropped, QoS 1 queued; a client that sends without reading its answers has its input held and its TCP window closed until it reads; one that ignores the closed window is disconnected once 2 MiB are held (DISCONNECT 0x97) |
| TLS KeyUpdate answers | one per period in which the broker sends nothing else (RFC 8446 §4.6.3; ADR-350) | further `update_requested` records are applied but not answered until the broker sends again |
| Receive window | broker backpressure | TCP window closes |
| Cross-core fan-out | 16 384 messages per core pair | QoS 0 dropped, QoS 1 kept |
| Telemetry backlog | 65 536 records per core | dropped and counted |
| Log lines | 100/s, burst 300 | suppressed and counted |
| A handler hogging its core | `watchdog.handler_budget_ms` (handshake steps: `watchdog.handshake_budget_ms`, ADR-071) | `watchdog.action` (log, drop the connection, reset); a core stuck for 100 budgets (≥ 1 s) resets the VM (smoke: `watchdog`) |
| A core that stops making progress | 2 health checks (20 s) | VM reset (a fresh boot is the recovery) |

Memory left by a peak is returned within 10 s (slab chunks, tables), so the
free-heap admission recovers after a storm instead of refusing forever. The
`storm` smoke scenario checks this with 3 rounds of 3 000 devices reconnecting
at once against an 8 MiB admission limit.

### Data integrity

- Telemetry: CRC-32C per record salted with the segment sequence, torn tails
  truncated on recovery, a new segment after recovery (smoke: `log-crash`,
  `log-tear`).
- SQLite: WAL with `synchronous=FULL`, `quick_check` at boot, refuse to serve on
  corruption in production (smoke: `db-crash`).
- Disk layout: CRC on the superblock and the double-buffered size table.

### Confidentiality

- Logs never contain secrets, keys, full certificates or payloads.
- Traffic secrets, record keys and handshake buffers are zeroized when dropped;
  record keys exist only on the stack while a record is sealed or opened.
- Observability goes to private collectors named in the build-time
  configuration. It is plain UDP and carries no payloads or secrets.
- **Image secrecy (H8, ADR-252).** The image holds the server's private key and
  the disk key, so the image is a secret. Building a production image outside CI
  (the `CI` variable unset) prints a boxed warning to stderr, every time
  (`scripts/mkiso.sh`; tested by `SMOKE_ONLY=secrecy`). The serial logs of an
  encrypted-at-rest boot, of the wrong-key and no-key refusals, on the dev kernel
  and on a release kernel with the production configuration, and the output and
  build logs of `make repro`, are scanned for the key bytes in every form a log
  could show them (`scripts/secret-scan.py`: raw, hex, base64, the EC scalar, PEM
  lines), with the image itself as the control that proves the scan can see them.
  What this does **not** cover: panics and fault reports on paths the scenarios do
  not reach (the redaction policy of ADR-172 and its `-open` controls cover the
  planted-secret case), and the image's own contents (it holds the keys by design).

### Encryption at rest (S7, ADR-240)

Optional (`storage.encryption = "aes-256-xts"`). The whole data partition but
the two superblock slots is AES-256-XTS, one 512-byte sector per data unit,
under a 64-byte key from the configuration; the superblock carries a keyed
check so a wrong key is refused before anything is read (`docs/DISK-FORMAT.md`
§14). What that does and does not do:
- With the key in the image (`disk_key_source = "image"`, the default) it
  protects the data partition only when it is taken **without the boot
  partition**: the installer copies the image's configuration slot, key
  included, to `/boot/urmqtt.cfg` on the ESP of the same disk (DISK-FORMAT §0),
  so a **snapshot or copy of the whole single-disk VPS volume holds the key
  next to the ciphertext and is readable** (R060-S7, ADR-373). What it does
  protect: a copy of the data partition alone, released or reused blocks of
  the provider's storage. Against a snapshot of the whole volume use
  `disk_key_source = "console"` (the key is then in no image and on no disk,
  only wrapped under passphrases).
- It does **not** protect against a **stolen ISO** (the key is inside it: the
  configuration holds the TLS private key as well), against someone who can
  read the running machine's memory, or against the cloud provider's
  hypervisor.
- **XTS is not authenticated.** A changed ciphertext sector decrypts to noise
  in the affected 16-byte blocks (the CRCs, the scrubber and SQLite's checks
  find it, as they find a flipped bit); an attacker with write access to the
  volume can also **roll back or swap whole sectors** between two snapshots.
  Integrity of the data against an active attacker on the storage is not a
  claim.
- **What stays visible:** the GPT, the superblock (layout, sizes, the UUID,
  that the disk is encrypted), which sectors were ever written, and the
  pattern and timing of access.
- **The key** is read from the configuration blob into the kernel's memory
  (like the TLS private key), used to build the cipher, and the 64-byte copy
  made for the open is wiped. The expanded round keys are wiped when the
  cipher is dropped. The configuration blob itself stays in memory. Rekeying
  and conversion are offline.
- **A weak or reused key** is the user's risk: the packer refuses a wrong
  length, equal halves and one repeated byte, nothing more. Generate it from
  `/dev/urandom`.
- **No hardware AES: refused**, never a silent software fallback.

### A disk key that is not in the image (LATER-7, ADR-325 to ADR-329)

With `storage.disk_key_source = "console"` the configuration holds no disk
key. The 64-byte key is random and is kept only wrapped, in up to two key
slots of the data partition's (plaintext) superblock: RFC 3394 AES key wrap
under PBKDF2-HMAC-SHA-256 of a passphrase, a per-slot salt and the disk's UUID
(`docs/DISK-FORMAT.md` §14.2). The kernel asks for the passphrase on the
console at every boot, before the store opens and before any listener exists.
- **What it adds:** a copy of the ISO, of the installed ESP or of the image's
  configuration no longer reads a copied data disk. The ISO still holds the
  server's TLS private key (ADR-252).
- **What the attacker gets instead:** the wrapped key in the superblock of a
  copied volume, guessable offline at one PBKDF2 (300 000 iterations by
  default, up to ten million per slot) per guess. **The passphrase is the
  key:** generate one of 20 characters or more. The header's cost and format
  cannot be edited downward (10 000 iterations at least), and an edited slot or
  key check is refused before any data is read (the key check, ADR-240).
- **Who can unlock:** whoever can type on the VM's console (the provider lets
  them into the customer's panel) and knows a passphrase. Wrong attempts are
  logged and paused 2 s each, with no lockout (an attacker at the console can
  copy the disk and guess offline anyway).
- **Availability:** no unattended restart. A crash, a watchdog reset or the
  provider's maintenance leaves the broker down, every port closed, until a
  person types the passphrase. The A/B trial timeout does not count the wait.
- **Rotation:** a passphrase change rewrites only the header, twice, so that no
  superblock keeps the old wrap (a cut between the two writes is repaired at the
  next open); the disk key itself is rotated by the offline `urmqtt-disk rekey`
  (a full rewrite), which empties the key slots. **A passphrase change does not
  lock out a leaked passphrase** (R060-S3, ADR-372): the disk key stays the
  same, so whoever holds an earlier copy of the header (a provider snapshot, a
  backup of the image) and the old passphrase unwraps the key from that copy,
  and it decrypts the current disk and everything written later. After a leak,
  `urmqtt-disk rekey` (with the VM stopped), then `keys add` a fresh passphrase.
- **Not protected:** the hypervisor (it sees the passphrase typed and the key in
  RAM), a stolen running VM, and the integrity of the data (XTS). No TPM, no
  network unlock (ADR-329).

### DMA isolation (H4b, ADR-305 to ADR-307)

With `devices.iommu = "auto"` or `"require"` the kernel drives the machine's IOMMU (Intel VT-d, AMD-Vi, Arm
SMMUv3) before any driver runs: from then on every device's DMA is blocked, and each device the broker drives
gets a translation domain of its own holding exactly the pages the kernel allocated for it (its virtqueues and
buffers; on a GIC also the MSI doorbell page). A device that writes anywhere else (the page tables, the key
slab, another device's buffers) is stopped by the unit; the fault is read by core 0 every 100 ms (at most 16
per unit per poll), counted in `$SYS/broker/iommu/faults` and logged (ADR-306). A virtio device that does not
use the platform's translation (no VIRTIO_F_ACCESS_PLATFORM) is treated as a device without isolation.
`require` refuses to boot when there is no IOMMU, a unit fails, or a driven device is outside every unit's
scope or bypasses it; `auto` goes on with a warning; `off` (the default) leaves the IOMMU as the firmware set
it. What it does not cover: interrupt remapping, reserved regions the firmware lists, more than 4 units or 32
ID ranges per unit, and any hardware other than QEMU's models (ADR-307). The firmware tables it reads (DMAR,
IVRS, IORT, the device tree) are fuzzed (`iommu_tables`).

The IOMMU stops a device's DMA, not the kernel's own writes to device registers. Those go wherever the
device's BARs and capabilities point, so the kernel checks the addresses (ADR-345): each virtio structure and
the MSI-X table must lie inside its BAR (sized by probing), and no device mapping may overlap RAM in the memory
map. Before v0.6.1 the MSI-X table's offset and size were not checked against the BAR, and a hostile device
could have the kernel write its MSI entries into RAM up to 4 GiB above the BAR.

### Supply chain

Pinned nightly toolchain and `Cargo.lock`; `--locked` builds; cargo-deny
(advisories, licenses, sources); vendored and checksummed Limine and SQLite;
SHA-pinned CI actions; OpenSSF Scorecard; SLSA provenance on releases.

## Residual risks

| Risk | Why it remains | Mitigation available today |
|---|---|---|
| The image contains the server key. | No secure key storage in the VM. TPM sealing was studied and not built (ADR-254). | Treat the ISO as a secret; rotate the key with a new image; a build outside CI says so loudly (ADR-252). |
| Theft of the control signing key **and** a control service identity. | Both are needed; then arbitrary revocation (DoS) or, with `allow_unrevoke`, unrevocation. | Offline key in an HSM/KMS (`--sign-cmd`); `allow_unrevoke = false` (default); revocations that must survive anything also in the image. |
| A restored old data-disk snapshot brings back old revocations and `seq`. | The disk is trusted not to be maliciously rolled back. | Image-listed revocations are re-applied at every boot; validity windows bound old messages. |
| DHCP and ARP are unauthenticated. | IPv4 on a shared L2 segment has no defence against on-link spoofing. | Static addressing (`network.mode = "static"`) and a private network for the VM. |
| IPv6 Neighbour Discovery and Router Advertisements are unauthenticated (no SEND, no RA guard in the host). | With `network.ipv6 = "slaac"`, a node on the link can advertise a router or a prefix, answer for the router's address or claim the broker's address (DAD: the broker then does not use it). IPv6 is off by default (ADR-334). | `"static"` (RAs are ignored) on a link the provider controls; the switch's RA guard; the limits stay per /64. |
| A fragmented IPv6 packet is dropped, never reassembled, and no ICMPv6 error is sent (ADR-330). | A peer whose path needs fragments, or that waits for Packet Too Big, gets nothing. | TCP follows the MSS the broker announces (MTU - 60); the RA's MTU option or `network.mtu` for smaller links. |
| Many source addresses defeat the per-address handshake limit. | A botnet can use the per-core in-flight and rate limits up. | Upstream filtering; the limits keep the broker alive for connected devices. |
| Devices behind one NAT share the per-address limits (`limits.max_connections_per_ip`, 1024 by default, and the handshake limit), and an attacker behind the same NAT can use the shared limit up. | The source address is all the SYN has; counting is per IPv4 address and per IPv6 /64 prefix (ADR-332). Past 32 768 addresses at once the table lets a new address through uncounted (`per_address/untracked`), because refusing it for a hash collision would be an outage. | Size the limit for the largest site (0 turns it off); watch `per_address/refused`; mutual TLS still keeps strangers from a session, the limit only bounds what they can hold open. |
| Plaintext MQTT (P1, only if enabled) gives up confidentiality, integrity and the broker's authenticity, and a sniffed login can be replayed. | That is what "no TLS" means. | Enable it only on a network the owner controls end to end; narrow `plaintext.allow_from`; keep a firewall in front; prefer `auth = "password"` over `anonymous` and `ip`. |
| Plaintext `auth = "ip"` trusts the source address. | An address on a shared segment can be forged. | Use it only where nobody can forge one; the boot report says so. |
| The password hashes in an image allow offline guessing (PBKDF2 at GPU speed). | An image is a file; there is no hardware-backed store, and no memory-hard function in the kernel (D-16, not now: ADR-267). | Long random passwords (the builder generates them); treat the ISO as a secret; change passwords with a new image. |
| Plaintext lock-out is by source address. | Devices behind one NAT share it; an attacker who shares it can lock the others out. | The allow-list is the better tool behind a NAT; raise `max_failed_auths_per_ip`. |
| Run-time password accounts (NOW-15, opt-in): the signing key together with a control service identity adds a login with the plaintext role's rights; the hashes on the data disk allow offline guessing like the image's; a restored old disk brings back old accounts and the old sequence number. | Same as the control channel's other residual risks (they are the same two keys and the same disk). Accounts are per disk, not per image. | Leave `limits.max_runtime_accounts` at 0 (the default) when the image's accounts are enough; long random passwords; offline key in an HSM (`--sign-cmd`); `remove-account` or `disallow` (allowlist mode) to cut one at once. |
| The export bridge (NEXT-8, opt-in) sends the messages on `bridge.topics` to another system and keeps that system's credential in the image; QoS 1 is at least once only while the broker runs (the queue is memory), QoS 0 at most once; a full queue drops messages (counted). | ADR-431 to ADR-434. An export without a durable queue and without import was the scope. | Narrow filters; a prefix; an upstream account that may only publish under the prefix; watch `$SYS/broker/bridge/messages/dropped/#` and `connected`; size the queue for the outage you accept; the firewall should allow the VM out to the upstream's address and port only. |
| The bridge's upstream is an IPv4 literal and is tested against Mosquitto 2.1.2 under QEMU only. | No DNS (NEXT-10); not run on a KVM VPS or against other brokers yet. | A fixed address for the upstream; test against your upstream before relying on it. |
| Statsd is plain UDP, and so is syslog unless `observability.log_tls` is set. | NEXT-7 (ADR-318) gives the syslog path a TLS form; statsd has none (ADR-319). | Collectors on a private network only, or `log_tls` for the log. |
| Log shipping over TLS (NEXT-7, opt-in): delivery is at most once, the collector is an IPv4 address (no DNS), the broker offers no client certificate. | ADR-316 point 5, ADR-317 point 2, ADR-319. Up to 64 KiB written into a connection that breaks may be lost; a full queue drops the oldest records (counted, reported). | Size `log_tls_queue_kb` for the longest collector outage you accept; give the collector a fixed address; the firewall should allow the VM out to that address and port only. |
| The metrics endpoint (if enabled) is plain HTTP behind an address allow-list. | Mutual TLS on it is not built (ADR-290, ADR-294); a source address on a shared segment can be forged. | A small `metrics.allow_from` (the monitoring host), a firewall in front, or a TLS-terminating proxy; keep it off if the numbers must not be seen on the path.|
| No hardware RNG on the cloud (Ampere Altra has no `RNDR`; virtio-rng may be absent). | Then the CSPRNG is seeded from CPU timing jitter, which is weaker evidence than a hardware source. | Health tests and a conservative estimate gate it (ADR-038), and it is logged at boot. The weak path is an explicit option (ADR-263): the builder, `urmqtt-config pack`, the boot log and `$SYS/broker/entropy/source` all say when it is allowed or was used. Prefer clouds with virtio-rng; `entropy.fallback = "none"` refuses to boot without a hardware source. |
| Side channels in the crypto. | RustCrypto implementations are designed to be constant-time. The tag checks and our one secret comparison are checked by dudect-style timing tests (`make ct`, H2), but the asymmetric code (P-256, X25519, Ed25519) is not measured here. | ChaCha20-Poly1305 is offered alongside AES-128-GCM; docs/CRYPTO.md lists what is checked. |
| The HHDM (direct map of all RAM) has a fixed base, so memory reachable through it (the heap's frames, packet buffers, the SQLite arena) is at a known address. | Randomising it means placing the kernel's windows around it (ADR-173). | The kernel image, the heap, the stacks and the page-table alias are randomised; the allocator checks of ADR-170 stay. |
| No forward-edge control-flow integrity on the Rust and C indirect calls. | kCFI crashes the pinned compiler on the dependency graph (ADR-175). | BTI on aarch64, W^X, PAC, KASLR. |
| No memory tagging on x86_64, on HVF or on most clouds; the SQLite arena and DMA buffers are never tagged. | FEAT_MTE2 is rare in VPS hardware (ADR-174). | The software checks of ADR-170. |
| No DMA isolation (IOMMU) on bare metal. | Deferred with bare metal (ADR-176); irrelevant to a VPS, whose devices are the hypervisor's. | None needed for a VM. |
| A kernel that dies before its block driver runs is not counted as a failed A/B trial. | The bootloader keeps no boot counter the kernel could use (ADR-295, ADR-296); the counter is the kernel's. | The trial timeout and every later crash are counted; `urmqtt-disk slots rollback` offline. A loader-level one-shot entry (BLI) would close it; it needs UEFI runtime services in the kernel, which LATER-6 did not add (ADR-324). |
| Downgrade protection is the offline tool's rule, not the firmware's. | No version counter exists (H8-W6, ADR-322); an attacker who can write the disk can write any older signed image that was not revoked. | `slots stage` and `update-boot` (also `--in-place` on an A/B disk, ADR-368) refuse an older release (unless `--allow-downgrade`), a kernel older than the store's schema, always, and a configuration format the kernel does not read; on an A/B disk a kernel without a build note is refused. A single-slot disk updated to a kernel before v0.6.0 (no build note) is not judged. Release images are staged only with their minisign signature. Under Secure Boot, revoke a superseded or leaked image by its loaders' Authenticode hashes in `dbx` (docs/secure-boot-keys.md, tested in OVMF and AAVMF). |
| Secure Boot rests on keys the operator holds, and nothing here is signed by the project. | Release images are unsigned (ADR-251, ADR-324); shim/MOK is not supported, so firmware that trusts only Microsoft's keys cannot boot them under Secure Boot; Proxmox, real PCs and cloud firmware are untested. | Your own PK/KEK/db, kept as docs/secure-boot-keys.md describes; `sign-iso` after configuring. |
| DMA isolation is off by default, and only tested against QEMU's IOMMU models. | `devices.iommu` (ADR-305) gives every driven device a domain with only its own pages, through VT-d, AMD-Vi or SMMUv3; it is `off` by default because a VPS's devices are the hypervisor's and an emulated IOMMU slows every DMA. Not run on real hardware; interrupt remapping is not enabled; reserved regions (RMRR/IVMD/RMR) are not mapped (ADR-307). With a GICv2m frame a device can still raise any SPI of the frame. | `devices.iommu = "require"` on bare metal or under a hypervisor whose device models you do not trust: the broker then refuses to boot without a working IOMMU covering every driven device, and `$SYS/broker/iommu/faults` counts blocked DMA. |
| The hypervisor sees everything. | Out of scope. | Choose the host. |
| 100k and 1M connections are not measured on the development host. | QEMU user networking on macOS stops near 10 240 sockets. | The per-connection footprint is flat from 1k to 10k (ADR-034); the storm test scales the heap down instead of the clients up. |
