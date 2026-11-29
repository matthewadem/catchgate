# CatchGate

**An open, self-hosted, install-time behavioral gate for npm packages.**

CatchGate installs a package inside a container with the network turned off, records every system call the installation makes, and blocks the package if one of three rules fires.

It is a working prototype with a measured evaluation. It is not ready to block packages on a real project. See [Results](#results) and [Limitations](#limitations).

> **Earlier results were withdrawn.** The numbers announced in the commits of November 20 and 21, 2026 were withdrawn on November 24. An audit found that the trace parser discarded system calls and that the script reading GuardDog's output had two bugs. Everything in this README is the corrected result.

## How it works

1. The package's dependencies are fetched in a separate networked container with npm's lifecycle scripts disabled, so no package code runs there.
2. The package is installed from its tarball in a throwaway container: network off, non-root user, and fake credential files planted first (`.npmrc`, `.ssh`, `.aws`, `.env`).
3. The install runs under `strace -f` with a 90 second limit.
4. The trace is reduced to an ordered list of file opens, program executions and connection attempts.
5. Three rules are applied:
   - **R1**: a successful read of a credential file, followed by a connection attempt.
   - **R2**: any connection attempt. With `CATCHGATE_STRICT_DNS=1`, lookups sent to the container's DNS resolver count too.
   - **R3**: the execution of a program that is not on the allowlist of expected build tools.

A package is blocked if any rule fires. The verdict lists the system calls that fired it.

## Results

Every verdict is computed from the stored trace, so every table can be rebuilt without installing a package again.

| | Malicious packages (243) | Ordinary packages (359) | Legitimate packages that ran an install script (114) |
|---|---|---|---|
| **CatchGate** | 116 flagged (47.7%) | 0 flagged | 57 flagged (50%) |
| **GuardDog** (static scanner) | 212 flagged (87.2%) | 39 flagged | 56 flagged (49%) |

- CatchGate figures use `CATCHGATE_STRICT_DNS=1`. Without it, 66 of the 243 malicious packages are flagged (27.2%).
- 115 of CatchGate's 116 detections were also flagged by GuardDog. On this dataset the gate added one package.
- Six ordinary packages were flagged for running `esbuild`. `esbuild`, `workerd` and `which` were then added to the allowlist. `CATCHGATE_BUILD_TOOLS=0` restores the earlier result.
- The malicious set comes from Datadog's dataset, and most of it was originally identified by GuardDog. That is the likely reason the gate added so little, and it means these results say nothing about packages GuardDog has never seen.

## Limitations

- **False positives.** On legitimate packages that have install scripts, the gate flags half. 48 ran an ordinary build tool that was not on the allowlist. 34 downloaded a prebuilt binary during install, which looks the same as a callback when the network is off.
- **The chain rule adds nothing.** npm itself reads `~/.npmrc` on every install, so R1 never fires without R2.
- **IPv6 is not parsed.** The rule engine reads IPv4 addresses only.
- **No compiler in the sandbox.** Native builds fail inside it, so an install script may behave differently than on a developer's machine.
- **The npm cache is writable from inside the sandbox.**

## Running it

You need Docker and Python 3. GuardDog is needed only for the comparison.

```sh
# fetch a tarball of an ordinary package into a scratch folder
mkdir -p corpus/try
docker run --rm -v "$PWD/corpus:/corpus" node:20-slim \
  npm pack is-object --pack-destination /corpus/try

# needed only when the package has dependencies
./scripts/prestage.sh corpus/try/is-object-1.0.2.tgz

# install it in the sandbox, then get the verdict
./scripts/run_install.sh corpus/try/is-object-1.0.2.tgz
python3 src/rules.py traces/is-object-1.0.2.trace
```

`run_install.sh` writes `traces/<tarball name>.trace`. `traces/` and `corpus/` are not committed.

## Data

- **Malicious set.** 243 npm packages from Datadog's [Open-Source Dataset of Malicious Software Packages](https://github.com/DataDog/malicious-software-packages-dataset), drawn in two seeded random samples (seeds 20261120 and 20261121) from its `malicious_intent` section.
- **Ordinary set.** 359 packages: 41 chosen by hand and 318 returned by four keyword searches of the npm registry. Only 4 of them have an install script.
- **Install-script set.** 120 legitimate packages that declare an install script and are not in the ordinary set, found with 34 keyword searches and ranked by monthly downloads; 114 of the 120 actually ran a script in the sandbox, and the table above uses that as its denominator. They were run with the rules fixed beforehand, as a test the rules had not been tuned on.

The members of each set are pinned in `results/`:

| File | Set | Format |
|---|---|---|
| `results/malicious_manifest.txt` | 243 malicious packages | tarball file name without `.tgz` |
| `results/benign_manifest.txt` | 359 ordinary packages | tarball file name without `.tgz` |
| `results/heldout_benign_manifest.txt` | 120 install-script packages | `name@version` |

## Reproducing the results

From the repository root, with the tarballs in `corpus/malicious`, `corpus/benign` and `corpus/benign_heldout`:

```sh
# CatchGate verdicts, both DNS policies
python3 src/regenerate.py corpus/malicious      results/malicious_verdicts.csv
python3 src/regenerate.py corpus/benign         results/benign_verdicts.csv
python3 src/regenerate.py corpus/benign_heldout results/heldout_benign_verdicts.csv

# GuardDog on the same tarballs, and the overlap
./scripts/guarddog_batch.sh corpus/malicious      results/guarddog_malicious.csv
./scripts/guarddog_batch.sh corpus/benign         results/guarddog_benign.csv
./scripts/guarddog_batch.sh corpus/benign_heldout results/guarddog_heldout.csv
python3 src/compare_guarddog.py results/malicious_verdicts.csv      results/guarddog_malicious.csv      results/paired_malicious.csv
python3 src/compare_guarddog.py results/benign_verdicts.csv         results/guarddog_benign.csv         results/paired_benign.csv
python3 src/compare_guarddog.py results/heldout_benign_verdicts.csv results/guarddog_heldout.csv results/paired_heldout.csv

# why each install-script package is flagged
python3 -I src/heldout_reasons.py . corpus/benign_heldout

# checks: a second, independent parser, and what the old parser missed
python3 -I src/validate_traces.py . /tmp/catchgate-validation
python3 -I src/summarize_validation.py /tmp/catchgate-validation/features.csv
python3 -I src/crosscheck_parsers.py . /tmp/catchgate-validation/features.csv
python3 -I src/compare_old_parser.py .
```

## Safety

Malicious samples are installed only inside throwaway containers with the network disabled, a non-root user, and fake credentials. No sample is executed on the host. No live attacker infrastructure is contacted.

## What remains

- A GitHub Actions demonstration of the gate in a pipeline.

## Use of AI tools

I used an AI assistant for debugging and for mechanical work: reading long strace traces, fixing regexes, and scripting the repetitive batch runs. The design, the experiments, and the writing are my own, and I re-ran every reported number.

## License

[MIT](LICENSE)
