#!/usr/bin/env python3
"""Checks that a log collector got the whole boot log (smoke group logtls, ADR-400).

    logship-check.py <label> <console-log> <collector-out> <prefix> <until-regex>

<console-log> is the broker's serial console. Every log line on it, from the
first one up to and including the first whose text matches <until-regex>,
must be at the collector as an RFC 5424 message with the same text and the
same sysUpTime (hundredths of a second since boot), in the same order.
<collector-out> holds one message per line behind <prefix> (`sink: msg ` for
scripts/logtls-sink.py, `udp:<port>: ` for scripts/syslog-udp-sink.py).

Prints one verdict line, `shipcheck[<label>]: all N console line(s) ...` or
`shipcheck[<label>]: MISSING ...` followed by the first missing lines, and
exits 0 in both cases: the scenario greps the verdict.
"""

import re
import sys

ESC = re.compile(r"\x1b\[[0-9;?=]*[A-Za-z]")
CONSOLE = re.compile(r"^\[ *(\d+)\.(\d{6})\] (ERROR|WARN |INFO |DEBUG|TRACE) (.*)$")
SYSLOG = re.compile(r'^<\d+>1 \S+ \S+ urmqtt cpu\d+ \S+ \[meta sysUpTime="(\d+)"\] (.*)$')
# A record keeps 254 bytes of a line; a longer one ends in `...` (urmqtt_log::RECORD_TEXT).
RECORD_TEXT = 254


def same(console_text, shipped):
    if console_text == shipped:
        return True
    cut = shipped[:-3] if shipped.endswith("...") else None
    return (
        cut is not None
        and len(console_text.encode()) > RECORD_TEXT - 3
        and console_text.startswith(cut)
    )


def main():
    label, console_path, out_path, prefix, until = sys.argv[1:6]
    until = re.compile(until)
    tag = f"shipcheck[{label}]"
    want = []
    found_until = False
    with open(console_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = CONSOLE.match(ESC.sub("", line).replace("\r", "").rstrip("\n"))
            if not m:
                continue
            up = (int(m.group(1)) * 1_000_000 + int(m.group(2))) // 10_000
            want.append((up, m.group(4)))
            if until.search(m.group(4)):
                found_until = True
                break
    if not found_until:
        print(f"{tag}: MISSING the console line that ends the check ({until.pattern!r}); {len(want)} console line(s) read")
        return
    got = []
    with open(out_path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line.startswith(prefix):
                continue
            m = SYSLOG.match(line[len(prefix) :].rstrip("\n"))
            if m:
                got.append((int(m.group(1)), m.group(2)))
    at = 0
    missing = []
    for up, text in want:
        hit = next(
            (i for i in range(at, len(got)) if got[i][0] == up and same(text, got[i][1])),
            None,
        )
        if hit is None:
            missing.append((up, text))
        else:
            at = hit + 1
    if missing:
        print(
            f"{tag}: MISSING {len(missing)} of {len(want)} console line(s) at the collector "
            f"({len(got)} message(s) received)"
        )
        for up, text in missing[:5]:
            print(f'{tag}: missing: sysUpTime {up} "{text[:120]}"')
        return
    up, text = want[0]
    print(
        f"{tag}: all {len(want)} console line(s) up to {until.pattern!r} are at the collector, in order "
        f'(first: sysUpTime {up} "{text[:80]}"; {len(got)} message(s) received)'
    )


if __name__ == "__main__":
    main()
