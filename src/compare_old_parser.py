#!/usr/bin/env python3
"""Re-measure what the parser missed before its 2026-11-24 fix.

Applies the old skip rule (drop every line containing "unfinished" or
"resumed") to every stored trace and compares with the fixed parser.
Read-only. Both parsers run with DNS counted as signal and without the
build-time executables on the allowlist, as the rules then stood.

Usage: python3 -I compare_old_parser.py <repo>
"""
import glob
import os
import sys

repo = sys.argv[1]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["CATCHGATE_STRICT_DNS"] = "1"
os.environ["CATCHGATE_BUILD_TOOLS"] = "0"
import parse_trace as P  # noqa: E402
import rules  # noqa: E402


def old_events(path):
    seq = 0
    with open(path, errors="replace") as fh:
        for line in fh:
            if "unfinished" in line or "resumed" in line:  # the old skip rule
                continue
            m = P.EXEC_RE.match(line)
            if m:
                seq += 1
                yield {"seq": seq, "pid": int(m.group(1)), "type": "exec", "target": m.group(2), "result": P.result_of(line)}
                continue
            m = P.OPEN_RE.match(line)
            if m:
                seq += 1
                yield {"seq": seq, "pid": int(m.group(1)), "type": "open", "target": m.group(2), "result": P.result_of(line)}
                continue
            m = P.CONNECT_RE.match(line)
            if m:
                inet = P.INET_RE.search(line)
                unix = P.UNIX_RE.search(line)
                target = f"{inet.group(2)}:{inet.group(1)}" if inet else (f"unix:{unix.group(1)}" if unix else "unknown")
                seq += 1
                yield {"seq": seq, "pid": int(m.group(1)), "type": "connect", "target": target, "result": P.result_of(line)}


def internet(evs):
    return sum(1 for e in evs if e["type"] == "connect" and ":" in e["target"] and not e["target"].startswith("unix:"))


def credential_reads(evs):
    return sum(1 for e in evs if e["type"] == "open" and e["result"] == "ok"
               and any(k in e["target"] for k in rules.CANARY_MARKERS))


def main():
    totals = {}
    for label in ("malicious", "benign"):
        counts = [0, 0, 0, 0, 0]
        for tgz in sorted(glob.glob(os.path.join(repo, f"corpus/{label}/*.tgz"))):
            trace = os.path.join(repo, "traces", os.path.basename(tgz)[:-4] + ".trace")
            old = list(old_events(trace))
            new = list(P.events(trace))
            counts[0] += internet(old)
            counts[1] += internet(new)
            counts[2] += credential_reads(old)
            counts[3] += credential_reads(new)
            counts[4] += bool(rules.evaluate(iter(old))) != bool(rules.evaluate(iter(new)))
        totals[label] = counts
        print(f"{label}: internet connect attempts  old parser {counts[0]}, fixed parser {counts[1]} "
              f"(hidden {counts[1] - counts[0]}) | credential-file reads  old {counts[2]}, fixed {counts[3]} "
              f"(hidden {counts[3] - counts[2]}) | packages with a different verdict {counts[4]}", flush=True)
    a, b = totals["malicious"], totals["benign"]
    print(f"TOTAL: connect attempts hidden {a[1] - a[0] + b[1] - b[0]}, credential-file reads hidden "
          f"{a[3] - a[2] + b[3] - b[2]}, wrong verdicts {a[4] + b[4]} ({a[4]} malicious, {b[4]} benign)")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: compare_old_parser.py <repo>")
    main()
