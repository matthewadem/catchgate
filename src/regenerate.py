#!/usr/bin/env python3
"""Rebuild the verdict table for a corpus from its stored traces.

A verdict is a pure function of the trace, so results never need a re-run
after a parser or rule change. Both DNS policies are evaluated on the same
trace: 'exempt' ignores resolver lookups, 'strict' counts any internet
connect attempt.

Usage: python3 regenerate.py <corpus-dir> <out-csv>
"""
import csv
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import rules
from parse_trace import events

TRACES = Path(__file__).parent.parent / "traces"


def summarize(fired):
    parts = []
    for f in fired:
        key = f["rule"]
        if key.startswith("R3:"):
            name = "R3:" + f["evidence"][0]["target"].rsplit("/", 1)[-1]
        else:
            name = key.split(" ")[0].rstrip(":")  # R1, R2
        parts.append(f"{name} x{f['count']}")
    return "|".join(parts)


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: regenerate.py <corpus-dir> <out-csv>")
    corpus, out = Path(sys.argv[1]), Path(sys.argv[2])
    with open(out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["package", "verdict_exempt", "rules_exempt", "verdict_strict", "rules_strict"])
        n = missing = 0
        for tgz in sorted(corpus.glob("*.tgz")):
            trace = TRACES / (tgz.stem + ".trace")
            if not trace.exists():
                w.writerow([tgz.stem, "NO_TRACE", "", "NO_TRACE", ""])
                missing += 1
                continue
            n += 1
            evs = list(events(trace))
            row = [tgz.stem]
            for mode in ("exempt", "strict"):
                os.environ["CATCHGATE_STRICT_DNS"] = "1" if mode == "strict" else ""
                fired = rules.evaluate(iter(evs))
                row += ["BLOCK" if fired else "ALLOW", summarize(fired)]
            w.writerow(row)
    print(f"{out}: {n} packages, {missing} without a trace")


if __name__ == "__main__":
    main()
