#!/usr/bin/env python3
"""Aggregates the validation features into the tables the paper needs.
Usage: python3 -I summarize_validation.py <features.csv>"""
import csv
import sys
from collections import Counter

rows = list(csv.DictReader(open(sys.argv[1])))
I = lambda v: int(v) if v not in ("", None) else 0  # noqa: E731
mal = [r for r in rows if r["set"] == "malicious"]
ben = [r for r in rows if r["set"] == "benign"]


def section(t):
    print(f"\n{'=' * 80}\n{t}\n{'=' * 80}")


def rate(label, num, den):
    print(f"  {label:46} {num:3}/{den:3} = {(num / den * 100 if den else 0):5.1f}%")


def bins(r):
    return [b for b in (r["unknown_ok"] + ";" + r["unknown_fail_only"]).split(";") if b]


# ------------------------------------------------- parser vs validator
section("A. PROJECT PARSER vs INDEPENDENT READ OF THE SAME TRACE FILES")
dis = [r for r in rows if r["v_verdict"] != r["verdict"]]
print(f"verdict disagreements: {len(dis)} of {len(rows)} traces")
for s in ("malicious", "benign"):
    d = [r for r in dis if r["set"] == s]
    print(f"  {s:9}: project ALLOW / validator BLOCK = {sum(1 for r in d if r['verdict'] == 'ALLOW'):3}"
          f"   project BLOCK / validator ALLOW = {sum(1 for r in d if r['verdict'] == 'BLOCK'):3}")
print("  Any disagreement here is a parser bug. (Until 2026-11-24 the project parser dropped calls that strace prints on two lines.)")
for s, sub in (("malicious", mal), ("benign", ben)):
    print(f"  {s}: internet connect attempts seen: validator {sum(I(r['v_inet']) for r in sub)}, project {sum(I(r['proj_connects']) for r in sub)}"
          f" | distinct non-allowlisted binaries per trace, summed: validator {sum(len(bins(r)) for r in sub)}"
          f" (the project parser reports exec events, {sum(I(r['proj_unknown_execs']) for r in sub)}; crosscheck_parsers.py compares the two like for like)")

# ------------------------------------------------------- malicious
section("B. MALICIOUS — denominators (from each tarball's own package.json)")
print(f"tarballs: {len(mal)}   distinct package names: {len({r['name'] for r in mal})}")
hooks = [r for r in mal if r["hooks"]]
started = [r for r in mal if r["script_started"] == "True"]
both = [r for r in mal if r["hooks"] and r["script_started"] == "True"]
print(f"declares an install hook:            {len(hooks)}   {dict(Counter(h for r in hooks for h in r['hooks'].split(';') if h))}")
print(f"install script actually started:     {len(started)}   (also declares a hook: {len(both)})")
ab = [r for r in hooks if r["script_started"] != "True"]
print(f"hook declared but script never ran:  {len(ab)}")
print(f"   of those: url/git deps {sum(1 for r in ab if r['url_deps'])}, >=1 dependency {sum(1 for r in ab if I(r['n_deps']) > 0)}, no dependencies {sum(1 for r in ab if I(r['n_deps']) == 0)}")

section("C. MALICIOUS — detection (dependencies pre-staged, DNS counted as signal), both parsers")
for name, key in (("Project parser", "verdict"), ("Independent validator", "v_verdict")):
    print(name)
    rate("all malicious tarballs", sum(1 for r in mal if r[key] == "BLOCK"), len(mal))
    rate("declares an install hook", sum(1 for r in hooks if r[key] == "BLOCK"), len(hooks))
    rate("hook declared AND script started", sum(1 for r in both if r[key] == "BLOCK"), len(both))
rate("ALLOW although hook declared and script started", sum(1 for r in both if r["v_verdict"] == "ALLOW"), len(both))

section("D. MALICIOUS — what each BLOCK rests on")
B = [r for r in mal if r["v_verdict"] == "BLOCK"]
recon = [r for r in B if r["unknown_ok"]]
extc = [r for r in B if I(r["ext"]) > 0]
dns_only = [r for r in B if not bins(r) and I(r["ext"]) == 0]
failbin_only = [r for r in B if not r["unknown_ok"] and I(r["ext"]) == 0 and I(r["dns"]) == 0]
print(f"BLOCK total: {len(B)}")
print(f"  ran a non-allowlisted binary successfully:          {len(recon)}")
print(f"  attempted a non-DNS external connection:            {len(extc)}  (not already counted above: {sum(1 for r in extc if not r['unknown_ok'])})")
print(f"  DNS attempts ONLY (no binary, no external connect): {len(dns_only)}")
print(f"       ... DNS issued from a shell-descended process:   {sum(1 for r in dns_only if I(r['dns_by_script']) > 0)}")
print(f"       ... DNS issued ONLY by npm's own process tree:   {sum(1 for r in dns_only if I(r['dns_by_script']) == 0)}")
print(f"       ... resolver addresses: {dict(Counter(a for r in dns_only for a in r['dns_addrs'].split(';') if a))}")
print(f"  failed exec of a non-allowlisted binary, nothing else: {len(failbin_only)}  {[(r['stem'][:30], r['unknown_fail_only']) for r in failbin_only][:8]}")
print(f"non-allowlisted binaries run successfully: {dict(Counter(b for r in B for b in r['unknown_ok'].split(';') if b))}")
print(f"external connect targets: {sorted({t for r in mal for t in r['ext_targets'].split(';') if t})}")

section("E. MALICIOUS — who makes the DNS attempt, ALL traces with any DNS")
anyd = [r for r in mal if I(r["dns"]) > 0]
print(f"traces with DNS attempts: {len(anyd)}")
print(f"  script started in that trace:            {sum(1 for r in anyd if r['script_started'] == 'True')}")
print(f"  at least one DNS from shell-descended:   {sum(1 for r in anyd if I(r['dns_by_script']) > 0)}")
print(f"  ALL DNS from npm's own tree, no script:  {sum(1 for r in anyd if I(r['dns_by_script']) == 0 and r['script_started'] != 'True')}")
print(f"  script ran, but every DNS came from npm: {sum(1 for r in anyd if I(r['dns_by_script']) == 0 and r['script_started'] == 'True')}")

section("F. MALICIOUS — the chain rule R1 vs plain R2")
r1 = sum(1 for r in B if "R1" in r["rule_kinds"].split("+"))
r2 = sum(1 for r in B if "R2" in r["rule_kinds"].split("+"))
print(f"project-parser BLOCKs with R1: {r1}   with R2: {r2}   R1 without R2: {sum(1 for r in B if 'R1' in r['rule_kinds'].split('+') and 'R2' not in r['rule_kinds'].split('+'))}")
print(f"~/.npmrc successfully opened by a SHELL-descended process: {sum(1 for r in mal if I(r['npmrc_ok_by_script']) > 0)} traces")

section("G. MALICIOUS — access to non-npmrc canaries (.ssh / .aws / .env)")
oc = [r for r in mal if r["other_canary_ok"]]
print(f"traces that successfully opened one: {len(oc)}")
print(f"  ... by a shell-descended process: {sum(1 for r in oc if I(r['other_canary_by_script']) > 0)}")
print(f"  files: {dict(Counter(f for r in oc for f in r['other_canary_ok'].split(';') if f))}")
for r in oc:
    print(f"      {r['v_verdict']:5} {r['stem'][:40]:40} script={I(r['other_canary_by_script'])}  {r['other_canary_ok'][:60]}")

section("H. MALICIOUS — hook ran, validator still says ALLOW")
miss = [r for r in both if r["v_verdict"] == "ALLOW"]
print(f"count: {len(miss)} of {len(both)}")
print(f"  opened a non-npmrc canary: {sum(1 for r in miss if r['other_canary_ok'])}")

# --------------------------------------------------------- benign
section("I. BENIGN — is the false-positive test a real test?")
bh = [r for r in ben if r["hooks"]]
bs = [r for r in ben if r["script_started"] == "True"]
bb = [r for r in ben if r["hooks"] and r["script_started"] == "True"]
print(f"tarballs: {len(ben)}   distinct names: {len({r['name'] for r in ben})}")
print(f"declares an install hook:        {len(bh)}")
print(f"install script actually started: {len(bs)}   (hook declared AND started: {len(bb)})")
print(f"verdicts: project {dict(Counter(r['verdict'] for r in ben))}   validator {dict(Counter(r['v_verdict'] for r in ben))}")
print(f"traces with ANY internet connect attempt: {sum(1 for r in ben if I(r['v_inet']) > 0)}")
nb = [r for r in ben if bins(r)]
print(f"traces with a non-allowlisted binary exec (validator): {len(nb)}")
for r in nb:
    print(f"      {r['v_verdict']:5} {r['stem'][:34]:34} hooks={r['hooks'] or '-':22} ok=[{r['unknown_ok']}] failed=[{r['unknown_fail_only']}]")
print(f"hook declared but script never started: {len(bh) - len(bb)}")
for key, name in (("verdict", "project parser"), ("v_verdict", "validator")):
    rate(f"false positives / all tarballs ({name})", sum(1 for r in ben if r[key] == "BLOCK"), len(ben))
    rate(f"false positives / script actually started ({name})", sum(1 for r in bb if r[key] == "BLOCK"), len(bb))
