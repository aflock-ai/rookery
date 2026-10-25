# tracebench: hill-climb cilock tracing speed without losing evidence

A judge for one question: is this candidate `cilock` faster at `cilock run --trace` than the baseline, on real
build shapes, **while recording at least everything the baseline records**? It is built to sit under an
optimization loop (a human or an agent proposes a change, tracebench says ACCEPT or not).

Why it exists: on 2026-10-12, for a Jenkins demo, eBPF tracing measured about 2.2x on a 600-class
Java build and ptrace 4.1x, with a fixed cost of about 1.5 s per traced step even on a 0.35 s build. A
developer feels that fixed cost on every small step.

## Rules the loop cannot change

They live in `tracebench.py`, not in the candidate, and a loop that edits them is out of bounds.

- **Fixed flags.** Base and candidate run with the same `FLAGS` (eBPF tracing, standard hardening,
  `--material-manifest`). A candidate cannot win by turning an attestor or a check off.
- **Fidelity gate.** Every candidate receipt must contain everything the baseline receipts agree on:
  command lines (run directory and numbers normalized), program names, product and material digests, and
  process and exec counts. It must add no coverage gap the baseline did not have, and keep the exit code.
  "Agree on" is computed across all baseline runs, so run-to-run noise (JVM thread names) is not held
  against the candidate, but a real loss always is. **A fidelity failure rejects the candidate at any speed.**
- **Interleaved timing.** Every round runs plain, base and candidate in a shuffled order, each on a fresh
  copy of the workload's input, after one warm-up of each. Load drift on the host hits all three.
- **Verdict needs confidence.** Score = geometric mean over workloads of the median per-round
  cand/base wall-time ratio (lower is better). A 4000-sample bootstrap over rounds gives a 95% interval.
  ACCEPT only when the whole interval is below 1.0; SLOWER when it is above; otherwise NO-CHANGE.
- **Verdict needs replication.** On 2026-10-24 (tracebench-1, c7i.4xlarge, kernel 7.0.0-1014-aws) one
  of four 5-round A/A runs on identical binaries came out SLOWER, CI [1.001, 1.044], and `file-read` moved
  9% between two A/A runs. So every `compare` runs the whole suite `REPLICATES` = 2 times, each with its
  own warm-up, a fresh round order (seed) and fresh input copies. The verdict is ACCEPT only if both
  replicates say ACCEPT, and SLOWER only if both say SLOWER. A REJECT-FIDELITY in either rejects. Any
  other mix is NO-CHANGE. `--replicates 1` is for diagnosis only: it can never ACCEPT.
- **Calibrated false-positive rate** (2026-10-24, tracebench-1, `bin/cilock-main` from 1b73f73ff9,
  `tb aa main 7` ten times, nothing else on the host): **0 of 20** single 7-round compares and **0 of
  10** replicated verdicts were anything but NO-CHANGE. With 20 samples that bounds the single-compare
  rate at 14% (95%, one-sided), not at zero. Scores ran 0.986 to 1.012. The spread between compares
  (SD 0.61%) was no wider than the bootstrap interval implies (0.74%), so at 7 rounds the interval was
  not too narrow on this host. Rerun the calibration after changing the host, the round count or the
  workloads.
- **Holdout.** `workloads/train/` is what the loop optimizes against. The holdout suite (C++ `make -j`, a
  Python test suite, a large git checkout) lives only on the benchmark host in `~/holdout`, not in this
  repository. The loop must not read or run it. A human runs `tb holdout` on the final candidate, and
  that is the number we report. A result quoted on the training suite alone is not a result.

## Training workloads

| Workload | Shape | Stresses |
|---|---|---|
| `java-small` | clone, javac 2 classes, jar | fixed per-run cost (the Jenkins demo build) |
| `java-large` | clone, javac 600 classes, jar | JVM, many file opens |
| `fork-storm` | 2000 `/bin/true` | per-exec cost |
| `file-read` | `cat` 4000 small files, 200 per command | per-open cost and hashing (20000 overflows the 4 MiB receipt limit) |
| `c-make` | 300 C files, `make -j` | many parallel compiler processes |
| `go-build` | cold build of a 200-file module | parallel compiler, cache writes |

Each is a bash file with `setup()` (builds the input tree once, not timed) and `run()` (timed).

## Customer-shape workloads

`workloads/customer/` holds builds shaped like a real customer's product, for reporting what tracing
costs at that scale. The loop does not optimize against them; run them with `TB_SUITE=customer`.

| Workload | Shape | Stresses |
|---|---|---|
| `acrobat-shape` | 4 repositories, 33 C++ shared libraries, 24 plugins, 11 helpers, 547 C++ files compiled for two architectures (1,094 compiles), generated headers, `cat` as lipo, `strip`, one `sha256sum` per binary as codesign, a 325 MiB prebuilt blob and 30 MiB of ICU data copied into the bundle, 400 Python modules byte-compiled | per-process cost at thousands of compiler processes, header opens, hashing large products |

`acrobat-shape` follows the layout of Acrobat for Mac's shipped binaries (34 frameworks, 24 plugins, 11
helpers, a 325 MB CEF framework). It runs on Linux with g++, so it measures the Linux tracer only; a Mac
build traces through the macOS backend and needs its own measurement. Untraced it takes 23.5 s on the
c7i.4xlarge.

## Running it

The host is a throwaway Linux box with eBPF (2026-10-12: an x86 EC2 c7i.4xlarge, Ubuntu 24.04, kernel
7.0.0-1014-aws, in its own VPC). Everything heavy runs there. `tb` runs commands on it as root.

```bash
export TRACEBENCH_HOST=ubuntu@<ip> TRACEBENCH_JUMP=<optional jump host>
./tb build main                       # baseline: sync this rookery tree, build ~/bin/cilock-main on the host
./tb aa main 5                        # harness self-check: main vs a copy of itself must be NO-CHANGE
./tb build try1 /path/to/rookery      # a candidate tree
./tb compare main try1 7              # verdict + results/<time>-main-vs-try1.json
./tb profile try1 java-small          # where the time goes (go tool pprof -top)
./tb holdout main try1 7              # human only, on the final candidate
```

Unit tests for the gate and the statistics: `python3 -m unittest test_tracebench`.

The work directory is `/srv/tracebench` (`$TRACEBENCH_WORK`). Never put it under `/tmp` or `/var/tmp`:
cilock classifies those as cache and records nothing there as a product or material, so every receipt
comes back empty and the gate has nothing to compare.

Each comparison also reports **product recall**: the share of the files the untraced build wrote that a
receipt records as products. The gate compares a candidate with the baseline; recall compares both with
what actually happened, so a baseline that loses evidence is visible. The harness lifts cilock's 4 MiB
signing limit for every mode alike (`CILOCK_MAX_ATTESTATION_BYTES`), because a customer-sized trace is
over it and cilock would otherwise refuse to sign.

## The loop

1. Profile the baseline on the workload with the worst overhead.
2. Change one thing in the tracer.
3. `tb build tryN`, `tb compare main tryN`. Keep it only on ACCEPT; on REJECT-FIDELITY the change lost
   evidence and is wrong regardless of speed.
4. Accepted candidates become the next baseline (`tb build` it as the new base and compare against it).
5. At the end, a human runs `tb holdout` on the original baseline against the final candidate.

Every comparison is appended to `history.jsonl` on the host.
