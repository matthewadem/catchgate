#!/usr/bin/env python3
"""CatchGate trace parser: strace -f output -> ordered JSONL events.

Keeps execve, open/openat and connect calls, one dict per event in file
order (order matters: the chain rule consumes it). System calls that strace
prints on two lines ("... <unfinished ...>" / "<... resumed>") are
reassembled before parsing; skipping them was the bug behind the withdrawn
2026-11-20/21 numbers.

Usage: python3 parse_trace.py <tracefile>   (prints JSONL to stdout)
"""
import json
import re
import sys

# --- line matchers ------------------------------------------------------------
# strace -f prefixes every line with the pid that made the call.
# exec:  12    execve("/usr/local/bin/npm", ["npm", ...], 0x...) = 0
EXEC_RE = re.compile(r'^\s*(\d+)\s+execve\("([^"]+)"')
# open:  22    openat(AT_FDCWD, "/home/devuser/.npmrc", O_RDONLY) = 18
# (older tooling prints `open(` without the AT_FDCWD first arg)
OPEN_RE = re.compile(r'^\s*(\d+)\s+open(?:at)?\((?:AT_FDCWD,\s*)?"([^"]+)"')
# connect: 20    connect(3, {sa_family=AF_INET, sin_port=htons(443),
#                           sin_addr=inet_addr("192.0.2.1")}, 16) = -1 ENETUNREACH
CONNECT_RE = re.compile(r'^\s*(\d+)\s+connect\(')
INET_RE = re.compile(r'sin_port=htons\((\d+)\).*?inet_addr\("([^"]+)"\)')
UNIX_RE = re.compile(r'sun_path="([^"]+)"')
# the return value sits after the closing paren of the arguments:
#   `) = 18`  -> ok      `) = -1 ENOENT (No such file or directory)` -> ENOENT
RESULT_RE = re.compile(r'\)\s*=\s*(-?\d+)(?:\s+([A-Z0-9_]+))?')
# strace -f interleaves threads: a call still running when another thread is
# scheduled gets printed as two lines,
#     22    openat(AT_FDCWD, "/home/devuser/.npmr <unfinished ...>
#     22    <... openat resumed>c", O_RDONLY|O_CLOEXEC) = 18
# Stash the head, stitch the tail on when it arrives, parse the whole call.
WANTED = ("execve", "open", "openat", "connect")
SPLIT_HEAD_RE = re.compile(r'^\s*(\d+)\s+(\w+)\(')
SPLIT_TAIL_RE = re.compile(r'^\s*(\d+)\s+<\.\.\. (\w+) resumed>(.*)$')


def result_of(line):
    """Translate a syscall's return text into 'ok' or the errno name."""
    m = RESULT_RE.search(line)
    if not m:
        return "unknown"
    value, errno = m.groups()
    if value.startswith("-"):
        return errno or value
    return "ok"


def events(path):
    """Yield one event dict per matched syscall, in file order."""
    seq, rejoined = 0, 0
    split = []  # (pid, syscall, head text) waiting for their "resumed" tail
    with open(path) as fh:
        for raw in fh:
            if "<unfinished ...>" in raw:
                head = raw.split("<unfinished ...>", 1)[0]
                m = SPLIT_HEAD_RE.match(head)
                if m and m.group(2) in WANTED:
                    split.append((m.group(1), m.group(2), head))
                continue
            line = raw
            m = SPLIT_TAIL_RE.match(raw)
            if m:
                for i, (pid, name, head) in enumerate(split):
                    if (pid, name) == (m.group(1), m.group(2)):
                        line = head + m.group(3)
                        del split[i]
                        rejoined += 1
                        break
                else:
                    continue  # its head was not a syscall we keep

            m = EXEC_RE.match(line)
            if m:
                seq += 1
                yield {"seq": seq, "pid": int(m.group(1)), "type": "exec",
                       "target": m.group(2), "result": result_of(line)}
                continue

            m = OPEN_RE.match(line)
            if m:
                seq += 1
                yield {"seq": seq, "pid": int(m.group(1)), "type": "open",
                       "target": m.group(2), "result": result_of(line)}
                continue

            m = CONNECT_RE.match(line)
            if m:
                inet = INET_RE.search(line)
                if inet:
                    target = f"{inet.group(2)}:{inet.group(1)}"  # addr:port
                else:
                    unix = UNIX_RE.search(line)
                    target = f"unix:{unix.group(1)}" if unix else "unknown"
                seq += 1
                yield {"seq": seq, "pid": int(m.group(1)), "type": "connect",
                       "target": target, "result": result_of(line)}
                continue
    print(f"rejoined {rejoined} split syscalls", file=sys.stderr)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: parse_trace.py <tracefile>")
    for ev in events(sys.argv[1]):
        print(json.dumps(ev))


if __name__ == "__main__":
    main()
