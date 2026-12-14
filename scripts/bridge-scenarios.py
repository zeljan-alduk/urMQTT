#!/usr/bin/env python3
"""The export bridge (NEXT-8, ADR-430 to ADR-434) against a booted dev VM.

    scripts/bridge-scenarios.py MODE BRIDGE_PORT TLS_PORT METRICS_PORT CERTDIR WORKDIR SERIAL_LOG

The VM (scripts/smoke.sh, group `bridge`) runs the dev configuration plus a
[bridge] section whose upstream is 10.0.2.2:BRIDGE_PORT, which is this
host's 127.0.0.1 on QEMU's user network. This script is that upstream: it
runs a Mosquitto broker there (TLS 1.3, client certificates required, a
password file), a subscriber on it, and the clients that publish into the
VM. WORKDIR holds the upstream's certificates (made by smoke.sh):

  up.pem, up.key   the upstream's certificate from the dev CA, for the name
                   upstream.test and the addresses 10.0.2.2 and 127.0.0.1
  rogue.pem        the same key and names, self-signed (another issuer)
  other-ca.pem     another CA, for an upstream that trusts only its clients

MODE:

  main     delivery (QoS 0, 1 and 2, a retained message, the topic prefix,
           both loop guards, a topic outside the filters), the counters in
           the info query, $SYS and the metrics endpoint, a reconnect after
           the upstream went away with messages queued meanwhile, and an
           upstream that stalls (SIGSTOP) while 4 MiB are published at a
           queue of 64 messages / 64 KiB: the queue stays within its bounds,
           the rest is dropped and counted, and the heap does not grow by
           more than a fraction of what was offered
  refused  an upstream whose certificate is from another CA, one that
           refuses the password, one that does not trust the bridge's client
           certificate; then a good one, which gets what waited meanwhile

Standard library only (and the mosquitto broker and clients). Prints one
"client: <scenario> ok|FAILED" line per scenario and exits non-zero if any
failed.
"""
import json
import os
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.request

MODE = sys.argv[1]
BP, TLS, MPT = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
DIR, WORK, SERIAL = sys.argv[5], sys.argv[6], sys.argv[7]
ADDR = rf"10\.0\.2\.2:{BP}"
ACCEPTED = "bridge: the upstream accepted the session"
PREFIX = "fleet/up/"
results = []
children = []


def report(name, ok, detail=""):
    results.append(ok)
    print(f"client: {name} {'ok' if ok else 'FAILED'} {detail}".rstrip(), flush=True)


def run(name, fn):
    try:
        ok, detail = fn()
    except Exception as e:  # noqa: BLE001 - a scenario that raises has failed
        ok, detail = False, f"{type(e).__name__}: {e}"
    report(name, ok, detail)


def which(name):
    for d in os.environ.get("PATH", "").split(os.pathsep) + ["/opt/homebrew/sbin", "/usr/local/sbin", "/usr/sbin"]:
        p = os.path.join(d, name)
        if os.access(p, os.X_OK):
            return p
    raise FileNotFoundError(f"{name} is not installed")


def serial():
    try:
        with open(SERIAL, "rb") as f:
            text = f.read().decode("utf-8", "replace")
    except FileNotFoundError:
        return ""
    return re.sub(r"\x1b\[[0-9;?=]*[A-Za-z]", "", text).replace("\r", "")


def count_serial(pattern):
    return len(re.findall(pattern, serial(), re.M))


def wait_serial(pattern, count=1, timeout=150):
    end = time.time() + timeout
    while time.time() < end:
        if count_serial(pattern) >= count:
            return
        time.sleep(0.2)
    raise TimeoutError(f"no {count}x {pattern!r} in the serial log within {timeout} s")


def wait_for(what, fn, timeout=30):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        last = fn()
        if last:
            return last
        time.sleep(0.3)
    raise TimeoutError(f"{what}: not within {timeout} s")


# ---- the upstream -------------------------------------------------------------


class Upstream:
    """A Mosquitto broker on 127.0.0.1:BP."""

    n = 0

    def __init__(self, cert="up.pem", client_ca=None, exporter_password="correct horse"):
        Upstream.n += 1
        self.log = os.path.join(WORK, f"upstream-{MODE}-{Upstream.n}.log")
        passwd = os.path.join(WORK, f"passwd-{MODE}-{Upstream.n}")
        if os.path.exists(passwd):
            os.remove(passwd)
        for i, (user, pw) in enumerate([("exporter", exporter_password), ("reader", "reader-pw")]):
            subprocess.run([which("mosquitto_passwd"), "-b", *(["-c"] if i == 0 else []), passwd, user, pw],
                           check=True, capture_output=True)
        os.chmod(passwd, 0o600)
        store = os.path.join(WORK, f"store-{MODE}")
        os.makedirs(store, exist_ok=True)
        conf = os.path.join(WORK, f"upstream-{MODE}-{Upstream.n}.conf")
        with open(conf, "w") as f:
            f.write(
                f"listener {BP} 127.0.0.1\n"
                f"cafile {client_ca or os.path.join(DIR, 'ca.pem')}\n"
                f"certfile {os.path.join(WORK, cert)}\n"
                f"keyfile {os.path.join(WORK, 'up.key')}\n"
                "require_certificate true\n"
                "tls_version tlsv1.3\n"
                "allow_anonymous false\n"
                f"password_file {passwd}\n"
                # A subscriber's session and what waits for it outlive a restart of the upstream.
                "persistence true\n"
                f"persistence_location {store}/\n"
                "queue_qos0_messages true\n"
                "max_queued_messages 10000\n"
                "log_dest stderr\n"
                "log_type all\n"
                "connection_messages true\n"
            )
        self.conf = conf
        self.p = None

    def start(self):
        out = open(self.log, "ab")
        self.p = subprocess.Popen([which("mosquitto"), "-c", self.conf], stdout=out, stderr=out)
        children.append(self.p)
        end = time.time() + 20
        while time.time() < end:
            try:
                socket.create_connection(("127.0.0.1", BP), timeout=1).close()
                return self
            except OSError:
                if self.p.poll() is not None:
                    raise RuntimeError(f"mosquitto exited with {self.p.returncode}, see {self.log}") from None
                time.sleep(0.1)
        raise TimeoutError("the upstream does not listen")

    def stop(self):
        if self.p and self.p.poll() is None:
            self.p.send_signal(signal.SIGCONT)
            self.p.terminate()
            try:
                self.p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()

    def stall(self):
        self.p.send_signal(signal.SIGSTOP)

    def resume(self):
        self.p.send_signal(signal.SIGCONT)

    def logged(self, pattern):
        with open(self.log, "rb") as f:
            return re.search(pattern, f.read().decode("utf-8", "replace")) is not None


def upstream_client(args):
    cert = os.path.join(DIR, "services/operator")
    return ["-h", "127.0.0.1", "-p", str(BP), "--cafile", os.path.join(DIR, "ca.pem"), "--cert", cert + ".pem",
            "--key", cert + ".key", "-u", "reader", "-P", "reader-pw", "-V", "mqttv311", *args]


class Subscriber:
    """A persistent session on the upstream that gets everything (QoS 1)."""

    def __init__(self, fresh=True):
        self.path = os.path.join(WORK, f"sub-{MODE}.out")
        if fresh:
            open(self.path, "w").close()
        self.p = None

    def start(self):
        out = open(self.path, "ab")
        self.p = subprocess.Popen(
            [which("mosquitto_sub"), *upstream_client(["-i", "smoke-sub", "-c", "-q", "1", "-t", "#", "-F", "%t %p q%q r%r"])],
            stdout=out, stderr=subprocess.DEVNULL)
        children.append(self.p)
        time.sleep(1.0)
        return self

    def stop(self):
        if self.p and self.p.poll() is None:
            self.p.terminate()
            self.p.wait(timeout=10)

    def lines(self):
        with open(self.path, "rb") as f:
            return f.read().decode("utf-8", "replace").splitlines()


# ---- clients of the VM --------------------------------------------------------


def vm_client(identity, args):
    cert = os.path.join(DIR, identity)
    return ["-h", "127.0.0.1", "-p", str(TLS), "--cafile", os.path.join(DIR, "ca.pem"), "--cert", cert + ".pem",
            "--key", cert + ".key", "--insecure", "-V", "mqttv311", *args]


def publish(identity, topic, payload, qos=0, retain=False):
    name = os.path.basename(identity)
    args = ["-i", name, "-t", topic, "-m", payload, "-q", str(qos)] + (["-r"] if retain else [])
    subprocess.run([which("mosquitto_pub"), *vm_client(identity, args)], check=True, capture_output=True, timeout=30)


def remaining_length(n):
    out = b""
    while True:
        b, n = n & 0x7F, n >> 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def flood(first, count, size, window=16):
    """`count` QoS 1 messages of `size` bytes on devices/device-001/load, numbered from `first`, from a minimal
    MQTT 3.1.1 client that returns once the broker acknowledged every one of them (mosquitto_pub -l may close
    the connection at the end of its input before everything it read went out: under TCG it lost half a flood)."""
    cert = os.path.join(DIR, "devices/device-001")
    ctx = ssl.create_default_context(cafile=os.path.join(DIR, "ca.pem"))
    ctx.check_hostname = False
    ctx.load_cert_chain(cert + ".pem", cert + ".key")
    s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", TLS), timeout=10))
    s.settimeout(60)

    def mstr(x):
        return struct.pack(">H", len(x)) + x.encode()

    def packet(first_byte, body):
        return bytes([first_byte]) + remaining_length(len(body)) + body

    try:
        s.sendall(packet(0x10, mstr("MQTT") + bytes([4, 2]) + struct.pack(">H", 60) + mstr("device-001")))
        if read_packet(s) != (0x20, b"\x00\x00"):
            raise RuntimeError("the flood's CONNACK")
        topic = mstr("devices/device-001/load")
        pending, sent = set(), 0
        while sent < count or pending:
            while sent < count and len(pending) < window:
                pid = sent % 65535 + 1
                payload = f"load-{first + sent:05d} ".ljust(size, "x").encode()
                s.sendall(packet(0x32, topic + struct.pack(">H", pid) + payload))
                pending.add(pid)
                sent += 1
            first_byte, body = read_packet(s)
            if first_byte != 0x40 or len(body) != 2:
                raise RuntimeError(f"the flood got packet type {first_byte >> 4} instead of a PUBACK")
            pending.discard(struct.unpack(">H", body)[0])
        s.sendall(b"\xe0\x00")
    finally:
        s.close()


def read_packet(sock):
    def need(n):
        data = b""
        while len(data) < n:
            c = sock.recv(n - len(data))
            if not c:
                raise EOFError("closed")
            data += c
        return data

    first = need(1)[0]
    n, shift = 0, 0
    while True:
        b = need(1)[0]
        n |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            break
    return first, need(n)


# The console answers a burst of 5 queries, then one every 2 s (crates/kernel/src/sys.rs, BURST and PERIOD_MS); a
# query past that is not answered. The scenarios poll the info query, so they keep to one query every 2.2 s and
# the limit never hides an answer (a query that is still not answered is a failure).
QUERY_GAP = 2.2
last_query = [0.0]


def info():
    """The operator asks $SYS/query/info over mutual TLS (a minimal MQTT 3.1.1
    client) and returns the JSON reply: the numbers as they are now."""
    wait = last_query[0] + QUERY_GAP - time.time()
    if wait > 0:
        time.sleep(wait)
    last_query[0] = time.time()
    cert = os.path.join(DIR, "services/operator")
    ctx = ssl.create_default_context(cafile=os.path.join(DIR, "ca.pem"))
    ctx.check_hostname = False
    ctx.load_cert_chain(cert + ".pem", cert + ".key")
    s = ctx.wrap_socket(socket.create_connection(("127.0.0.1", TLS), timeout=10))
    s.settimeout(15)

    def mstr(x):
        return struct.pack(">H", len(x)) + x.encode()

    def packet(first, body):
        return bytes([first, len(body)]) + body  # all bodies here are under 128 bytes

    try:
        s.sendall(packet(0x10, mstr("MQTT") + bytes([4, 2]) + struct.pack(">H", 60) + mstr("operator")))
        assert read_packet(s) == (0x20, b"\x00\x00"), "CONNACK"
        s.sendall(packet(0x82, struct.pack(">H", 1) + mstr("$SYS/query/info/response") + b"\x00"))
        first, body = read_packet(s)
        assert first == 0x90, "SUBACK"
        s.sendall(packet(0x30, mstr("$SYS/query/info")))
        while True:
            first, body = read_packet(s)
            if first >> 4 == 3:
                tl = struct.unpack(">H", body[:2])[0]
                assert body[2 : 2 + tl] == b"$SYS/query/info/response"
                return json.loads(body[2 + tl :])
    finally:
        s.close()


def bridge():
    return info()["bridge"]


def sys_topic(topic):
    out = subprocess.run(
        [which("mosquitto_sub"), *vm_client("services/operator", ["-i", "operator", "-t", topic, "-C", "1", "-W", "8"])],
        capture_output=True, text=True, timeout=20)
    return out.stdout.strip() or None


def metrics():
    with urllib.request.urlopen(f"http://127.0.0.1:{MPT}/metrics", timeout=10) as r:
        text = r.read().decode()
    return dict(line.rsplit(" ", 1) for line in text.splitlines() if line and not line.startswith("#"))


# ---- main: delivery, counters, reconnect, a stalled upstream ------------------


def delivery(sub):
    dev1, dev2, backend = "devices/device-001", "devices/device-002", "services/backend"
    publish(dev1, "devices/device-001/status", "s0", 0)
    publish(dev1, "devices/device-001/status", "s1", 1)
    publish(dev1, "devices/device-001/status", "s2", 2)
    publish(dev1, "devices/device-001/state", "kept", 1, retain=True)
    publish(dev1, "devices/device-001/telemetry/t", "outside-the-filters", 1)
    publish(backend, "fleet/all", "go", 1)
    # The loop guards: a topic that already carries the prefix, an ignored identity.
    publish(backend, "fleet/up/echo", "loop-prefix", 1)
    publish(dev2, "devices/device-002/status", "loop-identity", 1)
    want = [
        f"{PREFIX}devices/device-001/status s0 q0 r0",
        f"{PREFIX}devices/device-001/status s1 q1 r0",
        # QoS 2 here is QoS 1 upstream (bridge.qos caps at 1).
        f"{PREFIX}devices/device-001/status s2 q1 r0",
        f"{PREFIX}devices/device-001/state kept q1 r0",
        f"{PREFIX}fleet/all go q1 r0",
    ]
    wait_for("the five messages upstream", lambda: len(sub.lines()) >= len(want), 30)
    time.sleep(1.0)
    got = sub.lines()
    if got != want:
        return False, f"the upstream's subscriber got {got}"
    # The retained message is retained upstream: a new subscriber gets it.
    out = subprocess.run(
        [which("mosquitto_sub"), *upstream_client(["-i", "smoke-late", "-t", f"{PREFIX}devices/device-001/state",
                                                    "-F", "%p r%r", "-C", "1", "-W", "8"])],
        capture_output=True, text=True, timeout=20).stdout.strip()
    if out != "kept r1":
        return False, f"a late subscriber got {out!r} for the retained message"
    return True, ""


def counters():
    b = wait_for("the acknowledgements", lambda: (lambda x: x if x["messages"]["acked"] == 4 else None)(bridge()), 20)
    m = b["messages"]
    want_drops = {"queue_full": 0, "expired": 0, "loop_prefix": 1, "loop_identity": 1, "too_large": 0, "core_behind": 0}
    facts = [
        b["enabled"] is True, b["connected"] is True, b["sessions"] == 1, b["attempts"] >= 1, b["refused"] == 0,
        b["protocol_errors"] == 0, b["timeouts"] == 0, m["matched"] == 7, m["sent"] == 5, m["acked"] == 4,
        m["resent"] == 0, m["dropped"] == want_drops, b["queue"]["messages"] == 0, b["queue"]["inflight"] == 0,
        b["queue"]["limit"] == {"messages": 64, "bytes": 65536}, b["bytes_sent"] > 0,
    ]
    if not all(facts):
        return False, f"info query: {json.dumps(b)} ({facts})"
    # The retained $SYS topics are refreshed on a timer: wait for the refresh.
    wait_for("$SYS/broker/bridge/messages/sent = 5", lambda: sys_topic("$SYS/broker/bridge/messages/sent") == "5", 40)
    for topic, want in [("connected", "true"), ("messages/matched", "7"), ("messages/dropped/loop_prefix", "1"),
                        ("queue/limit/bytes", "65536")]:
        got = sys_topic(f"$SYS/broker/bridge/{topic}")
        if got != want:
            return False, f"$SYS/broker/bridge/{topic} = {got!r}, not {want!r}"
    s = metrics()
    for series, want in [("urmqtt_bridge_enabled", "1"), ("urmqtt_bridge_connected", "1"),
                         ("urmqtt_bridge_sessions_total", "1"), ("urmqtt_bridge_messages_matched_total", "7"),
                         ("urmqtt_bridge_messages_sent_total", "5"), ("urmqtt_bridge_messages_acked_total", "4"),
                         ('urmqtt_bridge_messages_dropped_total{reason="loop_identity"}', "1"),
                         ('urmqtt_bridge_messages_dropped_total{reason="queue_full"}', "0"),
                         ("urmqtt_bridge_queue_limit_messages", "64")]:
        if s.get(series) != want:
            return False, f"metrics: {series} = {s.get(series)!r}, not {want!r}"
    return True, ""


def reconnect(state):
    up, sub = state["up"], state["sub"]
    before = len(sub.lines())
    closed = rf"bridge: connection to {ADDR} (closed|reset by the peer|refused|timed out|failed)"
    n = count_serial(closed)
    sub.stop()
    up.stop()
    wait_serial(closed, n + 1)
    dev1 = "devices/device-001"
    publish(dev1, "devices/device-001/status", "down1", 1)
    publish(dev1, "devices/device-001/status", "down2", 1)
    publish(dev1, "devices/device-001/status", "down0", 0)
    b = wait_for("three messages queued", lambda: (lambda x: x if x["queue"]["messages"] == 3 else None)(bridge()), 20)
    if b["connected"] is not False:
        return False, f"connected while the upstream is gone: {json.dumps(b)}"
    # At least one attempt meets the closed port before the upstream is back (a failed attempt, counted).
    wait_serial(closed, n + 2, 60)
    state["up"] = up = Upstream().start()
    wait_serial(ACCEPTED, 2)
    state["sub"] = sub = Subscriber(fresh=False).start()
    want = [f"{PREFIX}devices/device-001/status down1 q1 r0", f"{PREFIX}devices/device-001/status down2 q1 r0",
            f"{PREFIX}devices/device-001/status down0 q0 r0"]
    # (The subscriber's new SUBSCRIBE also brings the upstream's retained messages again: not counted here.)
    def fresh():
        return [x for x in sub.lines()[before:] if not x.endswith(" r1")]

    wait_for("the queued messages upstream", lambda: len(fresh()) >= 3, 30)
    got = fresh()
    if got != want:
        return False, f"after the reconnect the upstream's subscriber got {got}"
    b = wait_for("an empty queue", lambda: (lambda x: x if x["queue"]["messages"] == 0 else None)(bridge()), 20)
    if not (b["connected"] is True and b["sessions"] == 2 and b["attempts"] >= 2 and b["failures"] >= 1):
        return False, f"info query: {json.dumps(b)}"
    return True, f"{b['attempts']} attempts, {b['failures']} failed"


# The heap bounds of the stalled-upstream scenario, for 4 MiB offered into a queue of 64 KiB: right after the
# flood, and once the cores have handed their cached memory back. Right after the flood each core's allocator
# cache (crates/mm/src/cached.rs) may still hold up to KEEP_BYTES per size class plus one refill of BATCH
# blocks before it gives memory back, so the peak bound grows with the core count: a fixed 1 MiB failed under
# TCG with 4 cores at +1186 KiB while the queue stayed in its bounds (CI run 49314778346).
QUEUE_HEAP = 64 * 1024
LINK_HEAP = 256 * 1024
KEPT_HEAP = 512 * 1024


def cache_heap_per_core():
    """The most a core's allocator cache keeps, read from crates/mm/src/cached.rs so the bound follows it."""
    src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "crates/mm/src/cached.rs")).read()

    def const(name):
        m = re.search(rf"pub const {name}: [^=]+= ([^;]+);", src)
        if not m:
            raise RuntimeError(f"crates/mm/src/cached.rs: no const {name}")
        return m.group(1)

    classes = [int(x) for x in re.findall(r"\d+", const("CLASSES"))]
    batch = int(const("BATCH"))
    keep = 1
    for factor in const("KEEP_BYTES").split("*"):
        keep *= int(factor.strip().replace("_", ""))
    return sum(keep + batch * c for c in classes)


def peak_heap(cores, offered):
    """The heap a bounded bridge may show right after the flood: the queue, the link's buffers, and every
    core's allocator cache full. It must stay well below what was offered, or the check proves nothing."""
    bound = QUEUE_HEAP + LINK_HEAP + cores * cache_heap_per_core()
    if bound * 4 > offered * 3:
        raise RuntimeError(f"the peak bound {bound} B for {cores} core(s) is too close to the {offered} B offered")
    return bound


def settled_info(timeout=45):
    """The info query once the heap in use stopped moving (the cores hand cached memory back after a peak)."""
    seen, i = [], info()
    end = time.time() + timeout
    while time.time() < end:
        seen.append(i["memory"]["used"])
        if len(seen) >= 4 and max(seen[-4:]) - min(seen[-4:]) <= 32 * 1024:
            break
        i = info()
    return i


def stalled(state):
    up, sub = state["up"], state["sub"]
    count, size = 4000, 1024
    # The same traffic first with the upstream working, so that what a publisher's connection and the
    # link allocate once is allocated before the heap is measured.
    flood(0, 300, size)
    wait_for("a drained queue", lambda: bridge()["queue"]["messages"] == 0, 60)
    i0 = settled_info()
    b0, heap0 = i0["bridge"], i0["memory"]["used"]
    timeouts = rf"bridge: connection to {ADDR} failed: the upstream did not answer"
    n_timeouts = count_serial(timeouts)
    sessions = count_serial(ACCEPTED)
    up.stall()
    try:
        flood(1000, count, size)

        def drops(b):
            return b["messages"]["dropped"]["queue_full"] + b["messages"]["dropped"]["core_behind"]

        last = {}

        def settled():
            # (What a shard took reaches core 0 a moment later.)
            i = info()
            b = last["bridge"] = i["bridge"]
            acked = b["messages"]["acked"] - b0["messages"]["acked"]
            return i if drops(b) - drops(b0) + b["queue"]["messages"] + acked >= count else None

        try:
            i1 = wait_for("every message of the flood queued or dropped", settled, 30)
        except TimeoutError as e:
            raise TimeoutError(f"{e}; before the flood {json.dumps(b0)}, last {json.dumps(last.get('bridge'))}") from None
        b1, heap1 = i1["bridge"], i1["memory"]["used"]
        q = b1["queue"]
        dropped = drops(b1) - drops(b0)
        matched = b1["messages"]["matched"] - b0["messages"]["matched"]
        peak = heap1 - heap0
        detail = (f"{count * size // 1024} KiB offered in {count} messages, {dropped} dropped, {q['messages']} queued "
                  f"({q['bytes']} bytes, {q['inflight']} in flight), heap {peak / 1024:+.0f} KiB right after the flood")
        if matched != count:
            return False, f"matched {matched} of {count}; {detail}"
        if not (0 < q["messages"] <= 64 and q["bytes"] <= 65536 and q["inflight"] <= 32):
            return False, f"the queue is outside its bounds: {detail}"
        # Everything was QoS 1: a message is in the queue or it was dropped (none is acknowledged).
        acked = b1["messages"]["acked"] - b0["messages"]["acked"]
        if dropped + q["messages"] + acked != count or dropped < count - 64 - acked:
            return False, f"the accounting does not add up ({acked} acknowledged): {detail}"
        # Without the bounds the heap would hold the 4 MiB offered. Right after the flood it holds the queue
        # (64 KiB), the link's buffers, and what the cores' allocator caches keep of the publisher's own
        # connection for a moment: at most peak_heap(), under three quarters of what was offered.
        bound = peak_heap(i1["cpu"]["cores"], count * size)
        detail += f" (bound {bound / 1024:.0f} KiB for {i1['cpu']['cores']} cores)"
        if peak > bound:
            return False, f"the heap grew: {detail}"
        # The bridge notices the silence (no PINGRESP, no PUBACK) and ends the connection.
        wait_serial(timeouts, n_timeouts + 1, 90)
        # The upstream is still stalled; the caches are handed back: what stays is the queue.
        i2 = settled_info()
        q2, kept = i2["bridge"]["queue"], i2["memory"]["used"] - heap0
        detail += f", {kept / 1024:+.0f} KiB once settled with {q2['messages']} queued"
        if not (0 < q2["messages"] <= 64 and q2["bytes"] <= 65536):
            return False, f"the queue is outside its bounds while the upstream is stalled: {detail}"
        if kept > KEPT_HEAP:
            return False, f"the heap stayed grown: {detail}"
    finally:
        up.resume()
    wait_serial(ACCEPTED, sessions + 1, 150)
    # What was kept is the newest (drop_oldest): the last message of the flood arrives.
    last = f"{PREFIX}devices/device-001/load load-{1000 + count - 1:05d} "
    wait_for("the newest message upstream", lambda: any(x.startswith(last) for x in sub.lines()), 60)
    b2 = wait_for("an empty queue", lambda: (lambda x: x if x["queue"]["messages"] == 0 else None)(bridge()), 60)
    if b2["timeouts"] < 1:
        return False, f"no timeout counted: {json.dumps(b2)}"
    return True, detail + f", {b2['timeouts']} timeout(s), {b2['messages']['resent']} resent"


def main_mode():
    state = {"up": Upstream().start()}
    state["sub"] = Subscriber().start()
    wait_serial(ACCEPTED)
    run("bridge-delivery", lambda: delivery(state["sub"]))
    run("bridge-counters", counters)
    run("bridge-reconnect", lambda: reconnect(state))
    run("bridge-stalled-upstream-bounded", lambda: stalled(state))


# ---- refused: certificates and the password ------------------------------------


def refused_mode():
    state = {}

    def rogue_upstream():
        state["up"] = Upstream(cert="rogue.pem").start()
        wait_serial(rf"bridge: connection to {ADDR} failed: TLS: Handshake\(\"invalid peer certificate: UnknownIssuer\"\)")
        # What is published meanwhile waits in the queue.
        publish("devices/device-001", "devices/device-001/state", "queued-while-refused", 1, retain=True)
        b = wait_for("one message queued", lambda: (lambda x: x if x["queue"]["messages"] == 1 else None)(bridge()), 20)
        ok = b["connected"] is False and b["sessions"] == 0 and b["failures"] >= 1
        if count_serial(rf"bridge: connected to {ADDR}") != 0:
            return False, "the link came up with a certificate from another CA"
        return ok, "" if ok else json.dumps(b)

    def wrong_password():
        state["up"].stop()
        state["up"] = Upstream(exporter_password="another password").start()
        wait_serial(rf"bridge: connection to {ADDR} failed: the upstream refused the session: CONNACK return code [45] ")
        b = bridge()
        ok = b["refused"] >= 1 and b["sessions"] == 0 and b["connected"] is False and b["queue"]["messages"] == 1
        return ok, "" if ok else json.dumps(b)

    def client_certificate_refused():
        state["up"].stop()
        ended = rf"bridge: connection to {ADDR} (failed|closed|reset by the peer)"
        n = count_serial(ended)
        # The upstream now trusts only client certificates of another issuer.
        state["up"] = Upstream(client_ca=os.path.join(WORK, "other-ca.pem")).start()
        wait_serial(ended, n + 1)
        wait_for("the upstream's refusal in its log",
                 lambda: state["up"].logged(r"(?i)(certificate verify failed|unknown ca|ssl|tls).*"), 20)
        b = bridge()
        ok = b["sessions"] == 0 and b["connected"] is False and b["queue"]["messages"] == 1
        return ok, "" if ok else json.dumps(b)

    def recovers():
        state["up"].stop()
        state["up"] = Upstream().start()
        wait_serial(ACCEPTED, 1, 200)
        got = wait_for(
            "the queued message upstream",
            lambda: subprocess.run(
                [which("mosquitto_sub"), *upstream_client(["-i", "smoke-late", "-t", f"{PREFIX}devices/device-001/state",
                                                            "-F", "%p r%r", "-C", "1", "-W", "5"])],
                capture_output=True, text=True, timeout=20).stdout.strip(), 40)
        b = bridge()
        ok = got == "queued-while-refused r1" and b["connected"] is True and b["sessions"] == 1
        return ok, "" if ok else f"{got!r} {json.dumps(b)}"

    run("bridge-upstream-certificate-refused", rogue_upstream)
    run("bridge-wrong-password-refused", wrong_password)
    run("bridge-client-certificate-refused", client_certificate_refused)
    run("bridge-recovers-after-refusals", recovers)


def cleanup():
    for p in children:
        if p.poll() is None:
            try:
                p.send_signal(signal.SIGCONT)
                p.kill()
                p.wait(timeout=5)
            except OSError:
                pass


def on_term(_sig, _frame):
    raise SystemExit(124)


signal.signal(signal.SIGTERM, on_term)
shutil.rmtree(os.path.join(WORK, f"store-{MODE}"), ignore_errors=True)
try:
    {"main": main_mode, "refused": refused_mode}[MODE]()
except Exception as e:  # noqa: BLE001 - a setup step that raises fails the run
    report(f"bridge-{MODE}-setup", False, f"{type(e).__name__}: {e}")
finally:
    cleanup()
sys.exit(0 if results and all(results) else 1)
