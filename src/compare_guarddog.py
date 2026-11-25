#!/usr/bin/env python3
"""Join CatchGate's verdicts with GuardDog's on the same tarballs.

GuardDog reports a count of rule hits, and its most common rule fires on any
package with an install script, so the overlap is printed at several
thresholds. Both inputs are keyed by tarball file name (without .tgz).

Usage: python3 compare_guarddog.py <verdicts-csv> <guarddog-csv> <out-csv>
"""
import csv
import sys

THRESHOLDS = (1, 2, 3, 4)


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: compare_guarddog.py <verdicts-csv> <guarddog-csv> <out-csv>")
    cg = {r["package"]: r for r in csv.DictReader(open(sys.argv[1]))}
    gd = {r["package"]: r for r in csv.DictReader(open(sys.argv[2]))}
    rows = []
    for name in sorted(cg):
        c, g = cg[name], gd.get(name)
        if g is None or g["guarddog_flag"] == "ERROR" or c["verdict_strict"] == "NO_TRACE":
            continue  # no usable verdict on both sides
        rows.append((c["verdict_exempt"] == "BLOCK", c["verdict_strict"] == "BLOCK",
                     int(g["guarddog_flag"])))
    with open(sys.argv[3], "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["package", "catchgate_dns_exempt", "catchgate_dns_strict", "guarddog_risks"])
        for exempt, strict, risks in rows:
            w.writerow([int(exempt), int(strict), risks])
    n = len(rows)
    print(f"compared: {n} packages   unusable (no verdict on both sides): {len(cg) - n}")
    print(f"  {'GuardDog needs':16}{'GuardDog':>16}{'both':>6}{'CatchGate only':>16}{'GuardDog only':>15}{'either':>16}")
    for label, idx in (("DNS exempt", 0), ("DNS strict", 1)):
        caught = {i for i, r in enumerate(rows) if r[idx]}
        for t in THRESHOLDS:
            dog = {i for i, r in enumerate(rows) if r[2] >= t}
            either = len(caught | dog)
            print(f"  {label}, >= {t} hit(s):{'':2}{len(dog):4}/{n} ({len(dog) / n * 100:4.1f}%)"
                  f"{len(caught & dog):6}{len(caught - dog):16}{len(dog - caught):15}"
                  f"{either:4}/{n} ({either / n * 100:4.1f}%)")


if __name__ == "__main__":
    main()
