#!/usr/bin/env python3
"""A UDP syslog collector for the smoke scenarios of the logtls group (ADR-400).

    syslog-udp-sink.py <port> <out> <seconds>

Listens on 127.0.0.1:<port> (the guest reaches it as 10.0.2.2:<port> through
QEMU's user network) and writes every datagram to <out> as
`udp:<port>: <message>`. Exits after <seconds>.
"""

import socket
import sys
import time


def main():
    port, out_path, seconds = sys.argv[1:4]
    end = time.time() + float(seconds)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # The boot's records come in one burst once the collector is reachable.
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    s.bind(("127.0.0.1", int(port)))
    s.settimeout(0.5)
    out = open(out_path, "a", buffering=1)
    out.write(f"udp-sink: listening on {port}\n")
    while time.time() < end:
        try:
            data = s.recv(65535)
        except socket.timeout:
            continue
        out.write(f"udp:{port}: " + data.decode("utf-8", "replace").replace("\n", " ") + "\n")
    out.write("udp-sink: done\n")


if __name__ == "__main__":
    main()
