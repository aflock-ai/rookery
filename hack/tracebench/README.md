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
- **Which files a build records, and which version of a file it last read, can vary too, and the gate is
  calibrated to it.** git's racy-clean refresh reads a different set of work-tree files every run, untraced
  as well: four plain runs of one checkout loop under strace read 9000, 9000, 8809 and 4418 distinct files
  (tracebench-1, 2026-10-25). A file read in several versions is recorded with the last one read. Requiring
  every file and digest all baseline runs happened to agree on failed an A/A of identical binaries. So for
  products, materials and subjects, missing files and changed digests are judged over **all replicates'
  runs pooled** (14 baseline and 14 candidate runs at the default 7 rounds x 2):
  - Each baseline run is held to the others (leave-one-out): did it miss a file all the others recorded, or
    record one with another digest than all of them agree on? Where no baseline run did, one missing (or
    changed) file in any candidate run fails, as before. The training workloads are all like this.
  - Where some did, two **permutation tests**: the **fewest** files any candidate run misses (or changes),
    for a loss in every run, and the **number** of candidate runs with any, for a loss in most. The pooled
    runs are split into baseline and candidate again and again (all splits when there are at most 10000,
    else 10000 drawn), each split re-judged against its own baseline, and p is the share that score at least
    as high. No assumption about the shape of the baseline's variation (a fixed bound did assume one, and was
    wrong: Codex review of #15585).
  - No test of this kind can see a loss in a few runs: with 3 lossy runs of 10 a side the smallest p any
    exchangeable test can give is C(17,7)/C(20,10) = 0.105. So it **escalates**. A run's *holes* are the
    files at least half of the runs that recorded fewer files than it recorded, and it did not. git's racy
    reads usually leave none (0 in 12 of 12 honest runs in one sample, but see below); a run that dropped
    files has about as many holes as it dropped (27 to 44 for the 1% build). The score is the candidate runs' holes in all; holes are counted over
    the whole pool, whichever runs are called baseline, so the permutation test of it is exact. When its p
    at 10 a side is 0.25 or less (`ESCALATE_P`; 3 lossy runs of 10 can reach no lower than 0.105) and
    nothing else rejected, that workload is extended to 40 runs a side and judged again over all 40 runs,
    the added ones included: every per-run check, every test above, and that score as one more test per
    kind of evidence. (The score alone passed added runs that recorded nothing at all, since empty runs have
    no holes, and digests changed in them: Codex review of #15585.) The
    extended test is valid on its own, so the early look only lowers its false-reject rate. With k of 40
    candidate runs lossy the smallest reachable p is C(80-k, 40-k)/C(80, 40): 0.0027 at k = 8, 9e-05 at 12
    (30%). A compare whose candidate runs have no holes never escalates.
  - **Multiplicity.** `SET_ALPHA` = 0.01 is the false-reject rate for the whole compare, not per workload:
    half goes to the first-stage tests, divided by their number (Bonferroni), and half to the second stage,
    divided by 20 (`STAGE2_TESTS`: five tests for each of three kinds, plus the five gap and count tests) times the number of workloads, whether or not they
    escalate. A divisor counting only the workloads that escalated is picked after seeing their p values
    and breaks the bound (Codex review of #15585: about 1.15% over three null workloads). Each stage draws
    enough permutations that a p can reach a quarter of its share (`FLOOR_SHARES`): 10000 draws stop at
    1e-4, and five varying workloads make 60 first-stage tests, whose share is under that.
  - **The bound leaves out the strict rule.** The 1% covers the permutation tests only. The strict rule (a
    file every baseline run recorded, or recorded with one digest, missing or changed in any candidate run)
    has no p and is not calibrated. It can reject an A/A: a path identical binaries record in 90% of runs
    is in all 10 baseline runs and missing from some candidate run with chance 0.9^10 x (1 - 0.9^10), about
    23% (computed, not measured; Codex review of #15585). The rule applies only to a kind where no baseline
    run, held to the others, missed (or changed) anything, so ten baseline runs that all happen to hold
    such a path switch it on. It did not fire in the 3 git A/A compares or the training-suite A/A below.
    That is no measured rate: nobody has counted how many paths sit near 90% in those workloads. Not
    recalibrated yet.
  - A recorded file without a digest fails in any run.
  - **Coverage gaps and process/exec counts are judged pooled too** (F0006, tracer-forge Phase 4 bench,
    2026-11-08). Byte-identical cilock binaries record a named gap in some runs only
    (`fanotify-closers-unattributed`, `probe-events-missed`, `products-unverified`) and a C build's process
    count moves by 1 or 2 between runs (6223 to 6225). Held run by run to every baseline run, an A/A of identical
    binaries came out REJECT-FIDELITY in 28 of 30 compares while its timing was NO-CHANGE in all 30. A compare
    now makes five more permutation tests per workload, inside the same SET_ALPHA budget (`GAP_COUNT_TESTS`):
    one for gaps, whose statistic is the largest excess, over all gap kinds, of candidate runs over baseline
    runs recording that kind; and two per count, the fewest candidate runs' shortfall below the lowest
    baseline run and the number of candidate runs below it, each re-judged against its own split's baseline.
    A gap or a lost process in every candidate run is caught at 1/C(2n, n); one in a run or two is not (the
    same limit as for files). One receipt judged alone (`fidelity(..., alone=True)`) keeps the old per-run rule.
  - **One path class, the train workloads' `$GOCACHE` roots, is judged statistically even where the baseline
    runs agree** (`GOCACHE_PATH_PREFIXES`: `$RUN/.gocache/` and `$RUN/mod/.gocache/`, by normalized path
    prefix; F0006). Go reuses a build-cache entry when it is already there, so identical builds read a different
    handful of entries per run, and the strict rule rejected 16 of those 30 A/A compares on one such file. A miss
    under those prefixes goes to the two permutation tests above, over those paths only; every other path keeps
    the strict rule. **Blind spot: a `$GOCACHE` entry lost in one run, or a few, is not caught.** go-build also
    runs with `GOTELEMETRY=off` now: Go's telemetry counter files were the other varying reads.
  - **A read cilock names `build-written` counts as recorded** (F0007, #18188; Cole, 2026-11-09). setuptools'
    `bdist_wheel` creates `dist-info/dependency_links.txt`, reads it and deletes it within milliseconds; in 2 of
    280 A/A runs cilock named that read in `processes[].unhashedOpens` with reason `build-written` (counted in
    `summary.diagnostics.unhashedOpensBuildWritten`) instead of digesting it, and the strict rule called the
    material missing. Now a material missing from a run is recorded if that run names that exact path
    `build-written` (`build_written_reads()`). Materials only, exact path only, never a path class. A read missing
    with no named outcome at all still fails strictly. Remove this once #18188 makes the outcome deterministic.
    (`GOTELEMETRY=off` above turned out to do nothing: the variable is non-settable; `go telemetry off` writes the
    mode file that stops the counters, and the bench image now runs it.)

  With 5 runs a side (`--replicates 1`) the smallest p is 1/252, above the share of any compare with more
  than two tests, so no test could reject there. A workload in that state with any p of `ESCALATE_P` or
  less is extended to 40 a side like an escalated one, rather than passed. The default pools 14 a side.

  Measured on tracebench-1 (2026-10-25, 5 rounds x 2 replicates, code frozen for the batch) on the git
  checkout loop of #15555 (20k-file repo, sparse checkout of 9000 files, three tags and main switched three
  times), with cilocks that drop a random 1% of their materials in every run, or the same 1% of paths
  (by path hash) in every run, or a random 1% in a random 30% of runs:

  What the second stage tests, and its divisor, changed after this batch (Codex rounds 3 and 4). Neither
  moves a row: no A/A run escalated, the 1% rows were decided at 10 a side, and the one escalated
  lossy compare had p = 0.52, above any share.

  | compare | result |
  |---|---|
  | A/A, git reads vary | NO-CHANGE 3 of 3, escalated 0 of 3 |
  | drops 1% every run | REJECT-FIDELITY at 10 a side (p = 6e-04) |
  | drops the same 1% of paths every run (held out: the statistics were not designed on it) | REJECT-FIDELITY at 10 a side (p = 1e-04) |
  | drops 1% in 30% of runs | **not caught, 0 of 3**: escalated 1 of 3 (+17 min), and at 40 a side p = 0.52 |
  | git reads pinned: drops the same 1% of paths | REJECT-FIDELITY (strict rule) |
  | training suite A/A | NO-CHANGE |

  The intermittent loss is not caught on this workload. Honest runs have holes too, sometimes many (141 and
  291 in two baseline runs), so the hole score cannot tell 3 or 4 lossy runs in 10, or 12 in 40, from the
  workload's own variation. A loss in every run, scattered or the same files each time, is caught at 10 a
  side. In batches under earlier versions of the trigger, 30% loss was caught in 2 of 5; those are not
  counted here because the rule changed after each.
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

## Calibrating cilock's self-reported overhead

`calibrate_overhead.py` checks the trace overhead cilock reports about itself
(`summary.diagnostics.overhead.total`) against the real cost. It reuses `run_once`, so every run gets the
same fresh input, work directory and run user as a compare. Each round runs one workload three ways in a
shuffled order: plain, `cilock run` without `--trace`, and traced. True overhead is the median traced wall
minus the median untraced-cilock wall. The captured fraction is the median self-report over that. It
changes no rule above and gives no verdict. It is a measurement of the self-report, reported per workload.

```bash
sudo python3 calibrate_overhead.py --bin ~/bin/cilock-NAME --suite workloads/train --rounds 5 --out cal.json
```

Results and their meaning: `docs/design/planned/trace-overhead-accounting.md` in the judge repo.

## The loop

1. Profile the baseline on the workload with the worst overhead.
2. Change one thing in the tracer.
3. `tb build tryN`, `tb compare main tryN`. Keep it only on ACCEPT; on REJECT-FIDELITY the change lost
   evidence and is wrong regardless of speed.
4. Accepted candidates become the next baseline (`tb build` it as the new base and compare against it).
5. At the end, a human runs `tb holdout` on the original baseline against the final candidate.

Every comparison is appended to `history.jsonl` on the host.
