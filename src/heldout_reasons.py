#!/usr/bin/env python3
"""Say why each package in a corpus is flagged: which programs it ran or tried
to run, and whether its install script made network attempts.

Usage: python3 -I heldout_reasons.py <repo> <corpus-dir>   e.g. corpus/benign_heldout
"""
import os
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import validate_traces as V  # noqa: E402  (also sets CATCHGATE_STRICT_DNS and imports the rule engine)


def names(field):
    return ",".join(sorted({b for b in field.split(";") if b}))


def main():
    if len(sys.argv) != 3:
        sys.exit("usage: heldout_reasons.py <repo> <corpus-dir>")
    repo, corpus = sys.argv[1], sys.argv[2].rstrip("/")
    rows = [r for r in V.features(repo, ((os.path.basename(corpus), corpus + "/*.tgz"),)) if r["verdict"] != "NO_TRACE"]
    n = len(rows)
    ran = sum(1 for r in rows if r["script_started"])
    flagged = [r for r in rows if r["verdict"] == "BLOCK"]
    print(f"\npackages with a trace: {n}   install script started: {ran}   no script activity: {n - ran}")
    print(f"flagged by the rules as they stand: {len(flagged)} of {n}")
    print(f"  ... because a program outside the allowlist ran:        {sum(1 for r in flagged if r['unknown_ok'])}")
    print(f"  ... because the install script made a DNS lookup:       {sum(1 for r in flagged if int(r['dns']) > 0)}")
    print(f"  ... because of a connection to a non-resolver address:  {sum(1 for r in flagged if int(r['ext']) > 0)}")
    print(f"  ... only because a program outside the allowlist was tried and is absent: "
          f"{sum(1 for r in flagged if not r['unknown_ok'] and int(r['dns']) == 0 and int(r['ext']) == 0)}")
    print("\nprograms outside the allowlist, by number of packages:")
    for kind, field in (("ran", "unknown_ok"), ("tried, absent", "unknown_fail_only")):
        counts = Counter(b for r in flagged for b in {x for x in r[field].split(";") if x})
        print(f"  {kind:15} {dict(counts.most_common(18))}")
    print("\neach flagged package, and the reason:")
    for r in sorted(flagged, key=lambda r: r["stem"]):
        why = []
        if r["unknown_ok"]:
            why.append("ran " + names(r["unknown_ok"]))
        elif r["unknown_fail_only"]:
            why.append("tried " + names(r["unknown_fail_only"]) + " (absent)")
        if int(r["dns"]):
            why.append(f"DNS lookup x{r['dns']} from {'the install script' if int(r['dns_by_script']) else 'npm'}")
        if int(r["ext"]):
            why.append("non-resolver connection: " + ",".join(sorted({t for t in r["ext_targets"].split(";") if t}))[:70])
        print(f"  {r['stem'][:38]:38} {'; '.join(why)[:150]}")


if __name__ == "__main__":
    main()
