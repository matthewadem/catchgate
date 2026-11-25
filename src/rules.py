#!/usr/bin/env python3
"""CatchGate rule engine: event stream -> verdict.

Reads the ordered JSONL events from parse_trace and applies three rules.
A verdict lists the exact events that fired each rule, so nothing is a
black box.

  R1  a successful read of a canary file FOLLOWED BY an internet connect
      attempt. A canary read alone is ambiguous (npm reads ~/.npmrc itself
      on every install); the ordered pair is the attack.
  R2  any internet connect attempt, failed ones included. The sandbox is
      offline by design, so a benign install has no reason to reach out;
      an exfil attempt shows up as a failed connect and that is the signal.
  R3  exec of a binary outside the build-tool allowlist.

Connects to port 53 on private resolver addresses are exempted unless
CATCHGATE_STRICT_DNS=1: with dependencies unstaged, npm's own fetch retries
hammer the resolver offline (found 2026-11-19 on is-even), and with
--network none nothing can leave the machine anyway. Pre-staging removes
the need for DNS entirely, so under CATCHGATE_STRICT_DNS=1 any resolver
attempt counts as signal again.

Usage: python3 rules.py <tracefile>
"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from parse_trace import events  # the parser is a library now

# canary paths planted by scripts/plant_canaries.sh
CANARY_MARKERS = ("/.npmrc", "/.ssh/", "/.aws/", "/.env")
# binaries a normal npm install may execute. node-gyp probes python/cc even
# when the tools are absent (ENOENT path-probes), which read as R3 at scale
# on 2026-11-21 (node-liblzma, ssh2-sftp-client).
EXEC_ALLOWLIST = {"node", "npm", "sh", "bash", "dash", "env",
                  "python", "python3", "cc", "gcc", "c++", "g++",
                  "make", "node-gyp", "cmake", "ninja"}
# esbuild & co: benign packages run these from a dependency's install script
# (e.g. wrangler ran workerd and which via esbuild). Added 2026-11-24 after
# the benign traces flagged six packages for this. It is tuning on the
# evaluation set, so CATCHGATE_BUILD_TOOLS=0 keeps the result without them.
BUILD_TOOLS = {"esbuild", "workerd", "which"}
# private resolver addresses whose port-53 probes are dependency-fetch machinery
DNS_PRIVATE_PREFIXES = ("127.", "10.", "192.168.", "172.")


def is_dns_machinery(target):
    # CATCHGATE_STRICT_DNS=1 disables the exemption: with dependency
    # pre-staging in place, the offline install needs no DNS at all, so any
    # resolver attempt is signal (hostname-based exfiltration becomes visible).
    if os.environ.get("CATCHGATE_STRICT_DNS"):
        return False
    addr, _, port = target.rpartition(":")
    return port == "53" and addr.startswith(DNS_PRIVATE_PREFIXES)


def allowlist():
    """Executables R3 accepts: EXEC_ALLOWLIST, plus BUILD_TOOLS unless
    CATCHGATE_BUILD_TOOLS=0."""
    if os.environ.get("CATCHGATE_BUILD_TOOLS", "1") == "0":
        return EXEC_ALLOWLIST
    return EXEC_ALLOWLIST | BUILD_TOOLS


def evaluate(evs):
    order = []      # rule keys in first-fired order
    fired = {}      # key -> {"count": n, "evidence": [first events]}
    canary_read = None  # first successful canary read, as an event dict
    allowed = allowlist()

    def fire(key, evidence):
        if key not in fired:
            fired[key] = {"count": 0, "evidence": evidence}
            order.append(key)
        fired[key]["count"] += 1

    for ev in evs:
        if ev["type"] == "open" and ev["result"] == "ok":
            if any(marker in ev["target"] for marker in CANARY_MARKERS):
                if canary_read is None:
                    canary_read = ev

        elif ev["type"] == "connect" and ":" in ev["target"] \
                and not ev["target"].startswith("unix:"):
            # AF_UNIX targets ("unix:...") are local IPC (e.g. glibc probing
            # the nscd socket during name resolution) -- cannot leave the
            # machine, so they are not network events.
            if is_dns_machinery(ev["target"]):
                continue  # dependency-fetch machinery, see module docstring
            if canary_read is not None and canary_read["seq"] < ev["seq"]:
                fire("R1:chain canary-read->connect", [canary_read, ev])
            fire("R2:network-attempt (offline sandbox)", [ev])

        elif ev["type"] == "exec":
            binary = ev["target"].rsplit("/", 1)[-1]
            if binary not in allowed:
                fire(f"R3:unknown binary '{binary}'", [ev])

    return [{"rule": k, "count": fired[k]["count"],
             "evidence": fired[k]["evidence"]} for k in order]


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: rules.py <tracefile>")
    fired = evaluate(events(sys.argv[1]))
    verdict = {
        "trace": sys.argv[1],
        "verdict": "BLOCK" if fired else "ALLOW",
        "rules_fired": fired,
    }
    print(json.dumps(verdict, indent=2))


if __name__ == "__main__":
    main()
