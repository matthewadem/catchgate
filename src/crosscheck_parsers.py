#!/usr/bin/env python3
"""Check the project's parser against the independent one, trace by trace.

Runs validate_traces.py first (it writes features.csv), then compares, for
every trace, the internet connect count, the successful canary reads, the set
of non-allowlisted binaries executed, and the verdict.

Usage: python3 crosscheck_parsers.py <repo> <features.csv>
"""
import csv
import json
import os
import subprocess
import sys

repo, feat = sys.argv[1], sys.argv[2]
rows = list(csv.DictReader(open(feat)))
I = lambda v: int(v) if v else 0  # noqa: E731
CODE = r'''
import json, sys
sys.path.insert(0, sys.argv[1] + "/src")
import parse_trace, rules
evs = list(parse_trace.events(sys.argv[2]))
allow = rules.allowlist()
print(json.dumps({
    "inet": sum(1 for e in evs if e["type"] == "connect" and ":" in e["target"]
                and not e["target"].startswith("unix:")),
    "canary": sum(1 for e in evs if e["type"] == "open" and e["result"] == "ok"
                  and any(k in e["target"] for k in rules.CANARY_MARKERS)),
    "binaries": len({e["target"].rsplit("/", 1)[-1] for e in evs
                     if e["type"] == "exec" and e["target"].rsplit("/", 1)[-1] not in allow}),
    "verdict": "BLOCK" if rules.evaluate(iter(evs)) else "ALLOW"}))
'''
mismatch = {"internet connect attempts": 0, "successful canary reads": 0,
            "non-allowlisted binaries": 0, "verdict": 0}
examples = []
n = 0
for r in rows:
    trace = os.path.join(repo, "traces", r["stem"] + ".trace")
    if not os.path.exists(trace):
        continue
    n += 1
    out = subprocess.run([sys.executable, "-I", "-c", CODE, repo, trace], capture_output=True, text=True,
                         env={"CATCHGATE_STRICT_DNS": "1", "PATH": os.environ["PATH"]})
    p = json.loads(out.stdout.splitlines()[-1])
    v = {"internet connect attempts": (p["inet"], I(r["v_inet"])),
         "successful canary reads": (p["canary"], I(r["v_canary_ok"])),
         "non-allowlisted binaries": (p["binaries"], len({b for b in (r["unknown_ok"] + ";" + r["unknown_fail_only"]).split(";") if b})),
         "verdict": (p["verdict"], r["v_verdict"])}
    for key, (mine, theirs) in v.items():
        if mine != theirs:
            mismatch[key] += 1
            if len(examples) < 5:
                examples.append((r["stem"], key, mine, theirs))
print(f"traces compared: {n}")
for key, count in mismatch.items():
    print(f"  {key:28} traces that differ: {count}")
for e in examples:
    print(f"    {e}")
