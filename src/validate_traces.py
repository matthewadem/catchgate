#!/usr/bin/env python3
"""Validation pass over stored CatchGate traces. READ-ONLY.

Re-derives per-package features straight from the raw strace files,
independently of the rule engine, so the headline numbers can be checked
against what the traces actually contain. Also counts the split-line
syscalls ("... <unfinished ...>" / "<... resumed>") the old parser dropped.

Usage: python3 -I validate_traces.py <repo> <outdir>
"""
import csv
import glob
import json
import os
import re
import sys
import tarfile
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ["CATCHGATE_STRICT_DNS"] = "1"
import parse_trace  # noqa: E402
import rules  # noqa: E402

PID = r"^\s*(\d+)\s+"
RE_HEAD = re.compile(PID + r"(\w+)\(")
RE_RES = re.compile(PID + r"<\.\.\. (\w+) resumed>(.*)$")
RE_EXEC = re.compile(
    PID + r'execve\("((?:[^"\\]|\\.)*)",\s*\[(.*?)\],\s*(?:0x[0-9a-f]+|NULL)[^)]*\)'
    r"\s*=\s*(-?\d+)(?:\s+([A-Z0-9_]+))?")
RE_ARGV01 = re.compile(r'^\s*"((?:[^"\\]|\\.)*)"\s*,\s*"((?:[^"\\]|\\.)*)"')
RE_CONNECT = re.compile(PID + r"connect\((.*)$")
RE_OPEN = re.compile(PID + r'open(?:at)?\((?:AT_FDCWD,\s*)?"([^"]+)"(.*)$')
RE_INET = re.compile(r'sin_port=htons\((\d+)\).*?inet_addr\("([^"]+)"\)')
RE_RESULT = re.compile(r"\)\s*=\s*(-?\d+)(?:\s+([A-Z0-9_]+))?")

SHELLS = {"sh", "bash", "dash"}
CANARY_MARKERS = ("/.npmrc", "/.ssh/", "/.aws/", "/.env")
WANT = {"execve", "connect", "openat", "open", "clone", "clone3", "vfork", "fork"}

TOTALS = Counter()  # cross-trace counters about split syscalls


def basename(p):
    return p.rsplit("/", 1)[-1]


def ok_of(rest):
    m = RE_RESULT.search(rest)
    return bool(m) and not m.group(1).startswith("-")


def analyze(trace_path):
    """One pass over a raw trace -> feature dict."""
    execs = defaultdict(list)   # pid -> [(path, argv0, argv1, argv_text, ok)]
    parent = {}                 # child pid -> parent pid
    conns = []                  # (pid, addr, port, ok)
    canary = []                 # (pid, path, ok, split)
    pending = defaultdict(list)  # (pid, syscall) -> [head text, ...]
    local = Counter()

    def handle(line):
        if "execve(" in line:
            m = RE_EXEC.search(line)
            if m:
                pid, path, argv, val, _ = m.groups()
                a = RE_ARGV01.match(argv)
                a0, a1 = (a.group(1), a.group(2)) if a else ("", "")
                execs[int(pid)].append((path, a0, a1, argv[:240], not val.startswith("-")))
            return
        if "connect(" in line:
            m = RE_CONNECT.match(line)
            if m:
                rest = m.group(2)
                im = RE_INET.search(rest)
                if im:
                    conns.append((int(m.group(1)), im.group(2), int(im.group(1)), ok_of(rest), bool(local["split"])))
                elif "sun_path" in rest:
                    conns.append((int(m.group(1)), "unix", None, ok_of(rest), bool(local["split"])))
                else:
                    # AF_INET6 (and anything else without an IPv4 address): the rule
                    # engine's target regex does not read these, so it never sees them.
                    conns.append((int(m.group(1)), "other", None, ok_of(rest), bool(local["split"])))
            return
        if "open" in line and any(k in line for k in CANARY_MARKERS):
            m = RE_OPEN.match(line)
            if m:
                pid, path, rest = int(m.group(1)), m.group(2), m.group(3)
                if any(k in path for k in CANARY_MARKERS):
                    canary.append((pid, path, ok_of(rest), local["split"]))
            return
        if "clone" in line or "fork(" in line:
            m = re.match(PID + r"(?:clone3?|vfork|fork)\(.*\)\s*=\s*(\d+)\s*$", line)
            if m:
                parent[int(m.group(2))] = int(m.group(1))
            return

    with open(trace_path, errors="replace") as fh:
        for raw in fh:
            if "<unfinished ...>" in raw:
                m = RE_HEAD.match(raw)
                name = m.group(2) if m else "?"
                TOTALS[f"split_heads:{name}"] += 1
                if m and name in WANT:
                    pending[(int(m.group(1)), name)].append(raw.split("<unfinished ...>")[0])
                continue
            if "resumed>" in raw:
                m = RE_RES.match(raw)
                if not m:
                    continue
                key = (int(m.group(1)), m.group(2))
                if m.group(2) not in WANT:
                    continue
                q = pending.get(key)
                if not q:
                    continue  # head was not one we keep
                local["split"] = 1
                handle(q.pop(0) + m.group(3))
                local["split"] = 0
                TOTALS[f"reassembled:{m.group(2)}"] += 1
                continue
            handle(raw)

    def shell_of(pid):
        """Arguments of the nearest shell at or above `pid` that ran successfully."""
        cur, hops = pid, 0
        while cur is not None and hops < 64:
            for path, a0, a1, argv, ok in execs.get(cur, []):
                if ok and basename(path) in SHELLS:
                    return argv
            cur = parent.get(cur)
            hops += 1
        return None

    exec_list = [e for lst in execs.values() for e in lst]
    sh_probe = any(basename(p) in SHELLS and a1 == "-c" for p, a0, a1, _, _ in exec_list)
    unknown_ok, unknown_fail = set(), set()
    for p, _, _, _, ok in exec_list:
        b = basename(p)
        if b not in rules.allowlist():
            (unknown_ok if ok else unknown_fail).add(b)

    dns = [c for c in conns if c[2] == 53]
    ext = [c for c in conns if c[2] is not None and c[2] != 53]
    by_script = lambda cs: sum(1 for c in cs if shell_of(c[0]) is not None)  # noqa: E731

    npmrc_ok = [c for c in canary if c[2] and "/.npmrc" in c[1]]
    other_ok = [c for c in canary if c[2] and "/.npmrc" not in c[1]]
    local["split_canary_ok"] = sum(1 for c in canary if c[2] and c[3])
    local["split_ext"] = sum(1 for c in ext if c[4])
    TOTALS["canary_reads_ok_from_split_lines"] += local["split_canary_ok"]
    TOTALS["ext_connects_from_split_lines"] += local["split_ext"]

    return {
        "script_started": sh_probe,
        "v_inet": len(dns) + len(ext),
        "v_verdict": "BLOCK" if (unknown_ok or unknown_fail or len(dns) + len(ext) > 0) else "ALLOW",
        "unknown_ok": ";".join(sorted(unknown_ok)),
        "unknown_fail_only": ";".join(sorted(unknown_fail - unknown_ok)),
        "dns": len(dns),
        "dns_by_script": by_script(dns),
        "dns_by_npm": len(dns) - by_script(dns),
        "dns_addrs": ";".join(sorted({c[1] for c in dns})),
        "ext": len(ext),
        "ext_by_script": by_script(ext),
        "ext_targets": ";".join(sorted({f"{c[1]}:{c[2]}" for c in ext})),
        "npmrc_ok": len(npmrc_ok),
        "v_canary_ok": sum(1 for c in canary if c[2]),
        "npmrc_ok_by_script": sum(1 for c in npmrc_ok if shell_of(c[0]) is not None),
        "other_canary_ok": ";".join(sorted({c[1] for c in other_ok})),
        "other_canary_by_script": sum(1 for c in other_ok if shell_of(c[0]) is not None),
    }


def tarball_meta(path):
    """Read package/package.json out of a tarball WITHOUT extracting anything."""
    try:
        with tarfile.open(path) as tf:
            member = tf.getmember("package/package.json")
            pkg = json.loads(tf.extractfile(member).read().decode("utf-8", "replace"))
    except Exception as e:  # noqa: BLE001
        return {"name": "", "version": "", "hooks": "", "n_deps": "", "url_deps": "", "err": str(e)[:60]}
    scripts = pkg.get("scripts", {}) or {}
    hooks = [h for h in ("preinstall", "install", "postinstall") if scripts.get(h)]
    deps = {}
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps.update(pkg.get(key) or {})
    url_deps = [d for d, spec in deps.items() if isinstance(spec, str) and re.match(r"^(https?:|git|file:)", spec)]
    return {"name": pkg.get("name", ""), "version": pkg.get("version", ""),
            "hooks": ";".join(hooks), "n_deps": len(deps), "url_deps": ";".join(url_deps), "err": ""}


def verdict_of(trace_path):
    fired = rules.evaluate(parse_trace.events(trace_path))
    kinds = sorted({f["rule"].split(" ")[0].split(":")[0] for f in fired})
    return ("BLOCK" if fired else "ALLOW"), "+".join(kinds)


CORPORA = (("malicious", "corpus/malicious/*.tgz"), ("benign", "corpus/benign/*.tgz"))
KEYS = ["set", "stem", "name", "version", "hooks", "n_deps", "url_deps", "err", "verdict", "rule_kinds",
        "script_started", "unknown_ok", "unknown_fail_only", "dns", "dns_by_script",
        "dns_by_npm", "dns_addrs", "ext", "ext_by_script", "ext_targets", "npmrc_ok",
        "npmrc_ok_by_script", "other_canary_ok", "other_canary_by_script",
        "v_inet", "v_verdict", "v_canary_ok", "proj_connects", "proj_canary_ok", "proj_unknown_execs"]


def features(repo, corpora=CORPORA):
    """One row of evidence per tarball in the given corpora."""
    rows = []
    for label, pattern in corpora:
        n = 0
        for tgz in sorted(glob.glob(os.path.join(repo, pattern))):
            stem = os.path.basename(tgz)[:-4]
            trace = os.path.join(repo, "traces", stem + ".trace")
            row = {"set": label, "stem": stem, **tarball_meta(tgz)}
            if os.path.exists(trace):
                row.update(analyze(trace))
                evs = list(parse_trace.events(trace))
                row["proj_connects"] = sum(1 for e in evs if e["type"] == "connect" and ":" in e["target"]
                                           and not e["target"].startswith("unix:"))
                row["proj_canary_ok"] = sum(1 for e in evs if e["type"] == "open" and e["result"] == "ok"
                                            and any(k in e["target"] for k in CANARY_MARKERS))
                row["proj_unknown_execs"] = sum(1 for e in evs if e["type"] == "exec"
                                                and e["target"].rsplit("/", 1)[-1] not in rules.allowlist())
                row["verdict"], row["rule_kinds"] = verdict_of(trace)
            else:
                row["verdict"], row["rule_kinds"] = "NO_TRACE", ""
            rows.append(row)
            n += 1
        print(f"{label}: {n} tarballs analysed", flush=True)
    return rows


def main(repo, outdir):
    rows = features(repo)
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "features.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=KEYS)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in KEYS})

    print(f"\nwrote features.csv ({len(rows)} rows)")
    print("\nSPLIT-SYSCALL audit (what a whole-line parser never sees):")
    for name in sorted(WANT):
        h, r = TOTALS[f"split_heads:{name}"], TOTALS[f"reassembled:{name}"]
        print(f"  {name:8} split head lines: {h:7}   reassembled here: {r:7}")
    print(f"  successful canary reads recovered ONLY from split lines: {TOTALS['canary_reads_ok_from_split_lines']}")
    print(f"  external (non-DNS) connect attempts recovered ONLY from split lines: {TOTALS['ext_connects_from_split_lines']}")
    print(f"  all split head lines, any syscall: {sum(v for k, v in TOTALS.items() if k.startswith('split_heads:'))}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: validate_traces.py <repo> <outdir>")
    main(sys.argv[1], sys.argv[2])
