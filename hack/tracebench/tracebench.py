#!/usr/bin/env python3
"""tracebench: measure cilock tracing overhead, and decide whether a candidate cilock is faster without
recording less. Built to sit under a hill-climbing loop: the loop proposes a cilock, this script judges it.

    tracebench.py setup   --suite DIR [--work W]                    build each workload's input tree once
    tracebench.py compare --base BIN --cand BIN --suite DIR [--rounds N] [--only a,b] [--out FILE]
    tracebench.py profile --bin BIN --suite DIR --workload NAME     CPU profile of one traced run

Rules the loop cannot change (they live here, not in the candidate):
  * cilock flags are fixed (FLAGS below). A candidate cannot win by turning attestors or hardening off.
  * Fidelity gate: every cand receipt must contain everything the baseline receipts agree on (command
    lines, program names, product and material digests, process and exec counts), add no coverage gap the
    baseline did not have, and keep the exit code. A fidelity failure rejects the candidate at any speed.
  * Timing is interleaved: each round runs plain, base and cand in a shuffled order on a fresh copy of the
    input, so load drift on the machine hits all three. The verdict needs a bootstrap 95% interval.
  * The holdout suite lives outside the repository. The loop never sees it; a human runs it on the winner.

Must run as root on Linux (eBPF). Workloads are bash files defining setup() and run().
"""
import argparse
import base64
import itertools
import json
import math
import os
import pathlib
import random
import resource
import shutil
import statistics
import subprocess
import sys
import time

FLAGS = ["--trace", "--capture-mode", "trace:ebpf", "--platform-url", "", "-a", "environment",
         "--material-manifest", "-l", "error"]


def set_tracer(name):
    """The tracer is a property of the experiment, not of the candidate: fixed per comparison, recorded in the result."""
    FLAGS[FLAGS.index("--capture-mode") + 1] = f"trace:{name}"


# Not under /tmp or /var/tmp: those are cilock cache patterns, and nothing under them is recorded as a
# product or material. With the work dir there, every receipt had 0 products (found 2026-10-13).
DEFAULT_WORK = "/srv/tracebench"
WORK = pathlib.Path(os.environ.get("TRACEBENCH_WORK", DEFAULT_WORK))
# A customer-sized trace is over cilock's 4 MiB signing limit, and cilock then refuses to sign at all.
# The limit protects the platform, not the measurement, so the harness lifts it for every mode alike.
MAX_ATTESTATION_BYTES = str(64 << 20)
os.environ.setdefault("CILOCK_MAX_ATTESTATION_BYTES", MAX_ATTESTATION_BYTES)
BOOTSTRAP = 4000


# ------------------------------------------------------------------ evidence ---

def normalize(text, run_dir):
    """Make a command line or a material/product path comparable across runs by replacing the run
    directory. Numbers stay: u1.c and u2.c are two files and two compiler commands, and folding them
    together would let a candidate drop all but one (Codex review of #12595). A command line or path that
    genuinely varies between runs (a pid, a random temp name) is not agreed on by the baseline runs, so
    stable() already leaves it out, and the process and exec counts still cover it."""
    return text.replace(str(run_dir), "$RUN")


class UnverifiedReceipt(Exception):
    """A receipt or inventory whose DSSE signature is missing or does not verify against the benchmark key."""


def pae(payload_type, body):
    """DSSE pre-authentication encoding: what the signature covers."""
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def public_key(private_pem):
    pub = pathlib.Path(str(private_pem) + ".pub")
    if not pub.exists():
        subprocess.run(["openssl", "pkey", "-in", str(private_pem), "-pubout", "-out", str(pub)], check=True,
                       capture_output=True)
    return pub


def verified_payload(path, pub):
    """The DSSE payload, only if one of its signatures verifies against `pub`. A candidate that stopped signing,
    or signed with another key, must not pass the gate on payload content alone (Codex review of #12595)."""
    import tempfile
    env = json.loads(pathlib.Path(path).read_text())
    body = base64.b64decode(env["payload"])
    sigs = env.get("signatures") or []
    if not sigs:
        raise UnverifiedReceipt(f"{path}: no signatures")
    with tempfile.TemporaryDirectory() as d:
        msg = pathlib.Path(d, "pae")
        msg.write_bytes(pae(env["payloadType"], body))
        for s in sigs:
            sig = pathlib.Path(d, "sig")
            sig.write_bytes(base64.b64decode(s.get("sig", "")))
            ok = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub), "-rawin",
                                 "-in", str(msg), "-sigfile", str(sig)], capture_output=True)
            if ok.returncode == 0:
                return json.loads(body)
    raise UnverifiedReceipt(f"{path}: no signature verifies against the benchmark key")


def _dsse(path):
    return verified_payload(path, public_key(key()))


def digest_value(d):
    """A recorded digest as one comparable value, or None when it carries no digest. Empty and null values
    are no digest: encoded naively, {"sha256": ""} became the truthy "sha256:" and passed the presence
    check while binding nothing (Codex review of #12595). A dict is reduced to its first non-empty algorithm."""
    if isinstance(d, dict):
        for alg, v in sorted(d.items()):
            if v:
                return f"{alg}:{v}"
        return None
    return d or None


def evidence(receipt, run_dir):
    """The facts the gate compares, from one receipt and its inventory companions."""
    pred = _dsse(receipt)
    atts = {a["type"].rsplit("/", 2)[-2]: a["attestation"] for a in pred["predicate"]["attestations"]}
    cr = atts["command-run"]
    summ = cr.get("summary") or {}
    totals = summ.get("totals") or {}
    # The statement's signed subject bindings (name -> "alg:digest"), compared like products.
    subjects = {}
    for sub in pred.get("subject") or []:
        subjects[normalize(sub.get("name", ""), run_dir)] = digest_value(sub.get("digest"))
    out = {"exitcode": cr.get("exitcode"), "subjects": subjects,
           "cmdlines": {normalize(c, run_dir) for c in cr.get("cmdlines") or []},
           # cilock's own process carries the binary's file name (cilock-main, cilock-try3), which
           # differs between base and candidate by construction; it is not evidence about the build.
           "programs": {c for c in cr.get("comms") or [] if not c.startswith("cilock")},
           "products": {}, "materials": {},
           "gaps": {g["kind"] for g in (summ.get("coverage") or {}).get("gaps", [])},
           "processes": totals.get("processes", 0), "execs": totals.get("execs", 0),
           "build_written": build_written_reads(cr, run_dir)}
    # A small tree is recorded inline as the attestation's leaves; a large one in an inventory file.
    sources = [(k + "s", (atts.get(k) or {}).get("leaves") or []) for k in ("product", "material")]
    for inv in pathlib.Path(receipt).parent.glob(pathlib.Path(receipt).name + "*inventory*.json"):
        p = _dsse(inv)["predicate"]
        key = "products" if p.get("kind") == "product" else "materials" if p.get("kind") == "material" else None
        if key:
            sources.append((key, p.get("entries", [])))
    for key, entries in sources:
        for e in entries:
            # Kernel state, not build inputs: the JVM reads /proc/sys/vm/overcommit_memory in some runs only.
            # A run directory on a tmpfs such as /dev/shm is the build itself, so its files always count.
            in_run = e["path"].startswith(str(run_dir).rstrip("/") + "/")
            if e["path"].startswith(("/proc/", "/sys/", "/dev/")) and not in_run:
                continue
            out[key][normalize(e["path"], run_dir)] = digest_value(e.get("fileDigest") or e.get("digest"))
    return out


# The reason prefix cilock gives an unhashed open whose bytes its born ledger proved the build itself wrote
# (commandrun writer_verdict.go reasonBuildWritten; counted in summary.diagnostics.unhashedOpensBuildWritten).
BUILD_WRITTEN = "build-written"


def build_written_reads(cr, run_dir):
    """Paths cilock named as build-written reads (normalized). F0007 / #18188: a file the build creates, reads and
    deletes within milliseconds (setuptools' dist-info dependency_links.txt) is sometimes named this way instead
    of digested. A compare counts such a read as recorded for that exact path, as a material only; a read missing
    with no named outcome still fails. Drop this once #18188 makes the outcome deterministic."""
    paths = cr.get("paths") or []
    out = set()
    for proc in cr.get("processes") or []:
        for u in proc.get("unhashedOpens") or []:
            if not str(u.get("reason", "")).startswith(BUILD_WRITTEN):
                continue
            path = u.get("path")
            if path is None and isinstance(u.get("pathId"), int) and 0 <= u["pathId"] < len(paths):
                path = paths[u["pathId"]]
            if path:
                out.add(normalize(path, run_dir))
    return out


def _recorded(run, k):
    """The paths of kind k a run recorded: its entries, plus, for materials, the reads cilock named build-written."""
    got = set(run.get(k, {}))
    return got | set(run.get("build_written", ())) if k == "materials" else got


def written_files(run_dir, since):
    """Files the untraced build wrote: changed at or after `since` (the copy keeps the template's mtimes)."""
    out = set()
    for root, _, files in os.walk(run_dir):
        for f in files:
            p = pathlib.Path(root, f)
            if p.lstat().st_mtime >= since:
                out.add(str(p.relative_to(run_dir)))
    return out


def recall(products, truth):
    """Share of the files the untraced build wrote that a receipt records as products."""
    if not truth:
        return 1.0
    got = {p.removeprefix("$RUN/") for p in products}
    return len(got & truth) / len(truth)


def stable(runs):
    """What every baseline run agrees on. Anything that varies between baseline runs (JVM thread names,
    timestamps in a log) is noise, and the gate does not hold a candidate to it.

    Which files a build records, and which version of a file it read last, can vary too: git's racy-clean
    refresh reads a different set of work-tree files every run, traced or not. So the reference also holds,
    for each baseline run held to the others (leave-one-out), how many files all of them recorded and it
    did not, and how many it recorded with another digest than all of them agree on. varying_misses() holds
    the candidate to those."""
    ref = {"exitcode": runs[0]["exitcode"]}
    for k in ("cmdlines", "programs"):
        ref[k] = set.intersection(*(r[k] for r in runs))
    for k in ("products", "materials", "subjects"):
        first = runs[0].get(k, {})
        ref[k] = {p: d for p, d in first.items() if all(r.get(k, {}).get(p) == d for r in runs[1:])}
        # A path every baseline run recorded must be recorded, even when its digest varies between runs.
        keys = [_recorded(r, k) for r in runs]
        ref[k + "_present"] = set.intersection(*keys)
        ref[k + "_absent_loo"] = [len(set.intersection(*(keys[:i] + keys[i + 1:])) - keys[i])
                                  for i in range(len(keys))] if len(keys) > 1 else []
        ref[k + "_changed_loo"] = [_changed_against_others(runs, k, i) for i in range(len(runs))] if len(runs) > 1 else []
    for k in ("processes", "execs"):
        ref[k] = min(r[k] for r in runs)
    return ref


def _changed_against_others(runs, k, i):
    """How many files baseline run i recorded with another digest than the one every other run agrees on."""
    others = runs[:i] + runs[i + 1:]
    mine = runs[i].get(k, {})
    return sum(1 for p, d in others[0].get(k, {}).items()
               if p in mine and mine[p] != d and all(r.get(k, {}).get(p) == d for r in others[1:]))


def fidelity(ref, cand, base_gaps, alone=True):
    """Problems with a candidate receipt against the baseline reference. Empty means it passes.

    Missing files and changed digests are judged over a candidate's runs together (varying_misses());
    alone=True judges this one receipt that way by itself. compare_once() passes alone=False and judges
    all of the candidate's runs at once, and then coverage gaps and process/exec counts are left to the pooled
    tests too (_gap_count_findings())."""
    problems = []
    if cand["exitcode"] != ref["exitcode"]:
        problems.append(f"exit code {cand['exitcode']} != {ref['exitcode']}")
    for k in ("cmdlines", "programs"):
        missing = ref[k] - cand[k]
        if missing:
            problems.append(f"{k} missing {len(missing)}: {sorted(missing)[:3]}")
    for k in ("products", "materials", "subjects"):
        got = cand.get(k, {})
        required = ref.get(k + "_present", set()) | set(ref.get(k, {}))
        # Present means recorded WITH a digest: an entry that stopped being hashed is not evidence. Strict.
        # A file not recorded at all, or recorded with another digest than every baseline run agreed on, is
        # judged over all the candidate's runs together, by varying_misses().
        undigested = sorted(p for p in required if p in got and not got[p])
        if undigested:
            problems.append(f"{k} without a digest {len(undigested)}: {undigested[:3]}")
    if alone:
        problems += varying_misses(ref, [cand])
        # A compare judges gaps and process/exec counts over all its runs pooled (set_findings(),
        # _gap_count_findings()): identical binaries vary in both (F0006). One receipt alone is held to them here.
        new_gaps = cand["gaps"] - base_gaps
        if new_gaps:
            problems.append(f"new coverage gap {sorted(new_gaps)}")
        for k in ("processes", "execs"):
            if cand[k] < ref[k]:
                problems.append(f"{k} {cand[k]} < {ref[k]}")
    return problems


# A candidate is rejected on missing files (or changed digests) when the chance of an honest split looking
# that bad is at most this. It is the family-wise rate for one compare: compare() divides it by the number
# of permutation tests it makes (Bonferroni).
SET_ALPHA = 0.01
# Splits of the pooled runs a permutation test draws when there are more than this many to enumerate. At
# 10 runs a side there are 184756; 10000 draws resolve p to 1e-4. compare() draws more when its Bonferroni
# share is smaller than FLOOR_SHARES times that.
PERMUTATIONS = 10000
# A Monte Carlo p is at least 1 / (draws + 1); compare() draws enough that this floor is at most 1 /
# FLOOR_SHARES of the Bonferroni share it tests against, so a p can reject however many tests a suite makes.
FLOOR_SHARES = 4


# F0006: the one path class whose misses are judged statistically even where the baseline runs agree. Go reuses
# a build-cache entry when it is already there, so identical builds read a different handful of entries under
# their $GOCACHE root per run, and the strict per-file rule rejected A/A compares of identical binaries. These are
# the train workloads' $GOCACHE roots, by normalized path prefix (real-go: $PWD/.gocache; go-build:
# mod/.gocache), fixed before the A/A that tests the rule (tracer-forge bench-phase4 REVIEW.md). Every other path
# keeps the strict rule. Blind spot: a $GOCACHE entry lost in one run, or a few, is not caught.
GOCACHE_PATH_PREFIXES = ("$RUN/.gocache/", "$RUN/mod/.gocache/")


def _in_gocache(path):
    return path.startswith(GOCACHE_PATH_PREFIXES)


class _Kind:
    """One kind of evidence (products, materials, subjects) of a pool of runs, as bitmasks over the runs, so
    a split of the pool into baseline and candidate is cheap to re-judge."""

    def __init__(self, runs, k):
        self.n = len(runs)
        paths = sorted(set().union(*(_recorded(r, k) for r in runs)))
        index = {p: i for i, p in enumerate(paths)}
        self.paths = paths
        self.present = [sum(1 << index[p] for p in _recorded(r, k)) for r in runs]
        # A path some runs recorded with different digests: which runs had which digest.
        self.classes = []
        for p in paths:
            by = {}
            for j, r in enumerate(runs):
                if p in r.get(k, {}):
                    by.setdefault(r[k][p], 0)
                    by[r[k][p]] |= 1 << j
            if len(by) > 1:
                self.classes.append((list(by.values()), sum(by.values())))

    def missing(self, base, cand, mask=-1):
        """For each candidate run, how many files every baseline run recorded and it did not (of `mask`'s paths)."""
        core = mask
        for j in base:
            core &= self.present[j]
        return [bin(core & ~self.present[j]).count("1") for j in cand]

    def gocache_mask(self):
        return sum(1 << i for i, p in enumerate(self.paths) if _in_gocache(p))

    def changed(self, base, cand):
        """For each candidate run, how many files it recorded with another digest than every baseline run."""
        bmask = sum(1 << j for j in base)
        cmask = sum(1 << j for j in cand)
        counts = [0] * self.n
        for classes, present in self.classes:
            for agreed in classes:
                if bmask & agreed == bmask:
                    ch = cmask & present & ~agreed
                    while ch:
                        low = ch & -ch
                        counts[low.bit_length() - 1] += 1
                        ch ^= low
                    break
        return [counts[j] for j in cand]


def _splits(n, n_cand, seed, draws=PERMUTATIONS):
    """The candidate halves of the splits a permutation test compares against: all of them when there are
    at most `draws`, else `draws` drawn with `seed`. The observed split is not among them."""
    if math.comb(n, n_cand) <= draws:
        return [list(c) for c in itertools.combinations(range(n), n_cand)], True
    rng = random.Random(seed)
    return [sorted(rng.sample(range(n), n_cand)) for _ in range(draws)], False


def _permutation_p(stat, n, n_cand, observed, seed, draws=PERMUTATIONS):
    """Chance that a split of the pooled runs into baseline and candidate, at random, scores at least
    `observed`: exact over every split when there are few, else Monte Carlo (counting the observed split)."""
    splits, exact = _splits(n, n_cand, seed, draws)
    at_least = 0
    for cand in splits:
        base = [j for j in range(n) if j not in set(cand)]
        if stat(base, cand) >= observed:
            at_least += 1
    return at_least / len(splits) if exact else (at_least + 1) / (len(splits) + 1)


# A workload whose candidate runs do not nest with other runs more than honest splits do, at this p or less
# at the first size, is extended to ESCALATE_RUNS a side and judged there (see set_findings()).
ESCALATE_P = 0.25
# Runs a side an escalated workload is extended to. With k of 40 candidate runs lossy the smallest p an
# exchangeable test can give is C(80-k, 40-k)/C(80,40): 0.0027 at k = 8, 9e-05 at 12 (30%); at 10 a side, 3 of
# 10 lossy, it is 0.105.
ESCALATE_RUNS = 40
# The per-run marker set_findings() returns when the compare should not decide at its size.
ESCALATE = "escalate"
# Permutation tests set_findings() makes for an escalated workload, at most: per kind of evidence, the
# fewest-misses and runs-with-misses tests for missing files and for changed digests, and the hole test, plus
# the gap and count tests (GAP_COUNT_TESTS).
# compare() divides the second stage's half of SET_ALPHA by this times the number of workloads, a divisor
# fixed before it knows which escalate: one counting only the escalated is chosen after seeing their p
# values, and over three null workloads that rule rejects about 1.15%, more than all of SET_ALPHA (Codex
# review of #15585, round 3).
# The gap test and the four count tests (_gap_count_findings()) a compare makes for every workload, whatever
# the runs show, so the Bonferroni divisor does not depend on the data.
GAP_COUNT_TESTS = 1 + 2 * 2
STAGE2_TESTS = 3 * 5 + GAP_COUNT_TESTS


def _hole_ranks(kind, runs):
    """Rank (ties averaged) of each run's holes: the files at least half of the runs that recorded fewer files
    than it recorded, and it did not. Reading more or fewer files, as git's racy reads do, leaves none; a run
    that dropped files it read has about as many as it dropped. Computed over the whole pool, the same
    whichever runs are called baseline, so a permutation of the ranks is an exact test."""
    counts, seen, holes = [0] * len(kind.paths), 0, {}
    size = {j: bin(kind.present[j]).count("1") for j in runs}
    # Runs of one size are judged together, against strictly smaller runs only, before any of them is
    # counted: otherwise which of two equal runs came first, a matter of labels, would change the score
    # (Codex review of #15585).
    for _, group in itertools.groupby(sorted(runs, key=lambda j: size[j]), key=lambda j: size[j]):
        group = list(group)
        need = (seen + 1) // 2
        for j in group:
            mask = kind.present[j]
            holes[j] = sum(1 for i, c in enumerate(counts) if seen and c >= need and not mask >> i & 1)
        for j in group:
            m = kind.present[j]
            while m:
                low = m & -m
                counts[low.bit_length() - 1] += 1
                m ^= low
        seen += len(group)
    order = sorted(runs, key=lambda j: holes[j])
    ranks, i = {}, 0
    while i < len(order):
        k = i
        while k + 1 < len(order) and holes[order[k + 1]] == holes[order[i]]:
            k += 1
        for x in order[i:k + 1]:
            ranks[x] = (i + k) / 2 + 1
        i = k + 1
    return ranks, holes


def _hole_p(kind, base, cand, seed, draws=PERMUTATIONS):
    """Permutation p of the candidate runs' holes in all (_hole_ranks()), and that total. A sum, not a rank
    sum: honest runs have none or a few, a lossy run about as many as it dropped, so the total is carried by
    the lossy runs and a few of them reach the smallest p their number allows."""
    _, holes = _hole_ranks(kind, base + cand)
    total = sum(holes[j] for j in cand)
    if not total:
        return 1.0, 0
    return _permutation_p(lambda b, c: sum(holes[j] for j in c), len(base) + len(cand), len(cand), total,
                          seed + 2, draws), total


def _gap_count_findings(pooled, n_base, seed, draws=PERMUTATIONS):
    """Coverage gaps and process/exec counts over a compare's pooled runs (the first n_base the baseline), as
    (problem or None, p) pairs: always GAP_COUNT_TESTS of them, so compare()'s Bonferroni divisor is fixed.

    F0006 (tracer-forge, 2026-11-08): byte-identical cilock binaries record a named gap in some runs only
    (fanotify-closers-unattributed, probe-events-missed, products-unverified) and a C build's process count
    moved by 1 or 2 between runs. Held run by run to every baseline run, an A/A rejected in 28 of 30 compares.

    - Gaps, one test: for each gap kind, how many more candidate runs than baseline runs record it; the
      statistic is the largest of those excesses, and its permutation p is over splits of the pooled runs, so
      one test covers every kind however many appear. A gap new in every candidate run reaches
      1/C(2n, n); one new in a few runs is not seen (the same limit as for files, README).
    - Counts, two tests per kind (processes, execs), re-judged per split against that split's baseline: the
      FEWEST runs' shortfall below the lowest baseline run, for a loss in every run, and the NUMBER of
      candidate runs below it, for a loss in most. A loss in one or two runs is not seen."""
    n = len(pooled)
    base, cand = list(range(n_base)), list(range(n_base, n))
    out = []
    kinds = {}
    for j, r in enumerate(pooled):
        for g in r.get("gaps", ()):
            kinds[g] = kinds.get(g, 0) | 1 << j

    def excess(c):
        cmask = sum(1 << j for j in c)
        return max((2 * bin(m & cmask).count("1") - bin(m).count("1") for m in kinds.values()), default=0)

    top = excess(cand)
    p = _permutation_p(lambda b, c: excess(c), n, len(cand), top, seed + 3, draws) if top > 0 else 1.0
    worst = sorted(g for g, m in kinds.items()
                   if 2 * sum(1 for j in cand if m >> j & 1) - bin(m).count("1") == top) if top > 0 else []
    out.append((f"coverage gap {worst} in {sum(1 for j in cand if kinds[worst[0]] >> j & 1)} of {len(cand)}"
                f" candidate runs and {sum(1 for j in base if kinds[worst[0]] >> j & 1)} of {len(base)} baseline"
                f" runs (permutation p={p:.2g})" if top > 0 else None, p))
    for k in ("processes", "execs"):
        vals = [r.get(k, 0) for r in pooled]

        def short(b, c, vals=vals):
            floor = min(vals[j] for j in b)
            return [max(0, floor - vals[j]) for j in c]

        d = short(base, cand)
        fewest, hit = min(d), sum(1 for x in d if x)
        p = _permutation_p(lambda b, c: min(short(b, c)), n, len(cand), fewest, seed + 4, draws) if fewest else 1.0
        out.append((f"{k} below every baseline run in all {len(cand)} candidate runs, by {fewest} to {max(d)}"
                    f" (permutation p={p:.2g})" if fewest else None, p))
        p = (_permutation_p(lambda b, c: sum(1 for x in short(b, c) if x), n, len(cand), hit, seed + 5, draws)
             if hit else 1.0)
        out.append((f"{k} below every baseline run in {hit} of {len(cand)} candidate runs, by up to {max(d)}"
                    f" (permutation p={p:.2g})" if hit else None, p))
    return out


def set_findings(base_runs, cand_runs, seed=7, escalated=False, draws=PERMUTATIONS):
    """How the candidate's runs compare with the baseline's on files every baseline run recorded that a
    candidate run did not, and files a candidate run recorded with another digest than every baseline run
    agrees on. Returns (problem or None, p) pairs; p None is a rule with no p, and every pair with a p is one
    test for compare()'s Bonferroni split.

    - Where no baseline run, held to the others, missed (or changed) any, one in any candidate run fails, as
      the gate always did.
    - Otherwise two permutation tests, each over splits of the pooled runs re-judged against their own
      baseline, so they hold whatever shape the baseline's variation has: the FEWEST misses (or changes) of
      any candidate run, for a loss in every run, and the NUMBER of candidate runs with any, for a loss in
      most. Neither can see a loss in a few runs: with 3 such runs of 10 a side the smallest p any
      exchangeable test can give is C(17,7)/C(20,10) = 0.105.
    - Escalation, for that. A run's holes are the files most runs that recorded fewer files than it did
      recorded and it did not (_hole_ranks()): none for git's racy reads, about as many as it dropped for a
      lossy run. The score is the candidate runs' rank sum of holes, and its permutation p at this size, if
      ESCALATE_P or less, returns (ESCALATE, None): compare() extends the workload to
      ESCALATE_RUNS a side and calls this again with `escalated`: every test above again, over all the runs,
      the added ones too, and that same score as one more test per kind, at most STAGE2_TESTS in all (Codex
      review of #15585, rounds 3 and 4: the hole test alone passed added runs that recorded nothing, and
      digests changed in them). The extended test is valid on its own, so stopping early when it would not be reached
      can only lower its false-reject rate. compare() gives each stage half of SET_ALPHA, the second divided
      by STAGE2_TESTS for every workload, fixed before any is selected, so the permutation tests' false-reject
      rate is at most SET_ALPHA (the strict rule has no p and is outside that bound; README "The bound leaves out
      the strict rule");
      an honest compare of a varying workload escalates about ESCALATE_P of the time."""
    ref = stable(base_runs)
    pooled = list(base_runs) + list(cand_runs)
    base, cand = list(range(len(base_runs))), list(range(len(base_runs), len(pooled)))
    out = []
    for k in ("products", "materials", "subjects"):
        kind = _Kind(pooled, k)
        if escalated and any(ref.get(k + "_absent_loo", [])):
            p, holes = _hole_p(kind, base, cand, seed, draws)
            out.append((f"{k}: candidate runs lack files most smaller runs recorded ({holes} holes in all over"
                        f" {len(cand)} runs a side, permutation p={p:.2g})" if holes else None, p))
        required = ref.get(k + "_present", set()) | set(ref.get(k, {}))
        missing = [sorted(required - _recorded(c, k)) for c in cand_runs]  # one recorded set per run, not per path
        changed = [sorted(p for p, d in ref.get(k, {}).items() if p in c.get(k, {}) and c[k][p] != d) for c in cand_runs]
        for what, per_run, loo, stat in ((f"{k} missing", missing, ref.get(k + "_absent_loo", []), kind.missing),
                                         (f"{k} changed", changed, ref.get(k + "_changed_loo", []), kind.changed)):
            worst = max(per_run, key=len) if per_run else []
            if not any(loo):
                if stat == kind.missing:
                    # Misses under a $GOCACHE root (GOCACHE_PATH_PREFIXES): the two permutation tests, over those
                    # paths only; always made here, so the number of tests does not depend on what was missed.
                    gc = kind.gocache_mask()
                    g_runs = [[p for p in r if _in_gocache(p)] for r in per_run]
                    g_worst = max(g_runs, key=len) if g_runs else []
                    gstat = lambda b, c: kind.missing(b, c, gc)  # noqa: E731
                    counts = gstat(base, cand)
                    fewest, hit = (min(counts), sum(1 for x in counts if x)) if counts else (0, 0)
                    p = (_permutation_p(lambda b, c: min(gstat(b, c)), len(pooled), len(cand), fewest, seed + 6, draws)
                         if fewest else 1.0)
                    out.append((f"{what} under $GOCACHE {fewest} to {len(g_worst)} in every one of {len(per_run)} runs"
                                f" (permutation p={p:.2g}): {g_worst[:3]}" if fewest else None, p))
                    p = (_permutation_p(lambda b, c: sum(1 for x in gstat(b, c) if x), len(pooled), len(cand), hit,
                                        seed + 7, draws) if hit else 1.0)
                    out.append((f"{what} under $GOCACHE in {hit} of {len(per_run)} runs, up to {len(g_worst)}"
                                f" (permutation p={p:.2g}): {g_worst[:3]}" if hit else None, p))
                    per_run = [[p for p in r if not _in_gocache(p)] for r in per_run]
                    worst = max(per_run, key=len) if per_run else []
                if worst:
                    out.append((f"{what} {len(worst)} in a run, where no baseline run held to the others did:"
                                f" {worst[:3]}", None))
                continue
            counts = stat(base, cand)
            fewest, hit = (min(counts), sum(1 for x in counts if x)) if counts else (0, 0)
            p = (_permutation_p(lambda b, c: min(stat(b, c)), len(pooled), len(cand), fewest, seed, draws)
                 if fewest else 1.0)
            out.append((f"{what} {fewest} to {len(worst)} in every one of {len(per_run)} runs (permutation"
                        f" p={p:.2g}): {worst[:3]}" if fewest else None, p))
            p = (_permutation_p(lambda b, c: sum(1 for x in stat(b, c) if x), len(pooled), len(cand), hit, seed + 1,
                                draws) if hit else 1.0)
            out.append((f"{what} in {hit} of {len(per_run)} runs, up to {len(worst)} (permutation p={p:.2g}):"
                        f" {worst[:3]}" if hit else None, p))
        if not escalated and any(ref.get(k + "_absent_loo", [])) and _hole_p(kind, base, cand, seed)[0] <= ESCALATE_P:
            out.append((ESCALATE, None))
    return out + _gap_count_findings(pooled, len(base_runs), seed, draws)


def judge_findings(findings, alpha):
    """The problems among (problem, p) findings: every problem with no p, and those with p <= alpha."""
    return [msg for msg, p in findings if msg and msg != ESCALATE and (p is None or p <= alpha)]


def varying_misses(ref, cands, base_runs=None, alpha=SET_ALPHA):
    """Problems with the candidate's runs (see set_findings()). Without the baseline runs themselves only
    the strict rule can be applied: where no baseline run held to the others missed (or changed) any."""
    if base_runs is not None:
        return judge_findings(set_findings(base_runs, cands), alpha)
    problems = []
    for k in ("products", "materials", "subjects"):
        required = ref.get(k + "_present", set()) | set(ref.get(k, {}))
        for what, per_run, loo in (
                (f"{k} missing", [sorted(required - _recorded(c, k)) for c in cands],
                 ref.get(k + "_absent_loo", [])),
                (f"{k} changed", [sorted(p for p, d in ref.get(k, {}).items() if p in c.get(k, {}) and c[k][p] != d)
                                  for c in cands], ref.get(k + "_changed_loo", []))):
            worst = max(per_run, key=len) if per_run else []
            if worst and not any(loo):
                problems.append(f"{what} {len(worst)} in a run, where no baseline run held to the others did:"
                                f" {worst[:3]}")
    return problems


# ---------------------------------------------------------------- statistics ---

def _geomean(xs):
    return math.exp(sum(math.log(x) for x in xs) / len(xs))


def decide(rounds_by_workload, fidelity_ok, seed=7):
    """rounds_by_workload: {workload: [{"plain": s, "base": s, "cand": s}, ...]} (wall seconds).
    Score = geometric mean over workloads of median(cand/base) per round. Lower is better.
    The 95% interval comes from resampling rounds within each workload."""
    ratios = {w: [r["cand"] / r["base"] for r in rs] for w, rs in rounds_by_workload.items()}
    score = _geomean([statistics.median(v) for v in ratios.values()])
    rng = random.Random(seed)
    boots = sorted(_geomean([statistics.median(rng.choices(v, k=len(v))) for v in ratios.values()])
                   for _ in range(BOOTSTRAP))
    ci = (boots[int(0.025 * BOOTSTRAP)], boots[int(0.975 * BOOTSTRAP) - 1])
    if not fidelity_ok:
        decision = "REJECT-FIDELITY"
    elif ci[1] < 1.0:
        decision = "ACCEPT"
    elif ci[0] > 1.0:
        decision = "SLOWER"
    else:
        decision = "NO-CHANGE"
    return {"decision": decision, "score": score, "ci": ci,
            "per_workload": {w: statistics.median(v) for w, v in ratios.items()}}


# On 2026-10-24 a 5-round compare of identical binaries came out SLOWER, CI [1.001, 1.044]. A verdict therefore
# needs this many independent compares (each with its own round order, warm-up and input copies) that agree.
# Calibration the same day (README, "Calibrated false-positive rate"): 0 of 20 7-round A/A compares were not NO-CHANGE.
REPLICATES = 2


def replicated(decisions, required=REPLICATES):
    """One verdict from independent compares. A fidelity failure in any rejects. ACCEPT and SLOWER need
    `required` compares that all say so; anything else, including too few compares, is NO-CHANGE."""
    if "REJECT-FIDELITY" in decisions:
        return "REJECT-FIDELITY"
    for d in ("ACCEPT", "SLOWER"):
        if len(decisions) >= required and all(x == d for x in decisions):
            return d
    return "NO-CHANGE"


def replicate_seeds(seed, n):
    """A round-order seed per replicate: consecutive from `seed` when given (reproducible), otherwise fresh,
    so two compares of the same pair never share an order."""
    if seed is None:
        seed = random.SystemRandom().randrange(1 << 30)
    return [seed + i for i in range(n)]


# ------------------------------------------------------------------- running ---

def key():
    k = WORK / "key.pem"
    if not k.exists():
        WORK.mkdir(parents=True, exist_ok=True)
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(k)], check=True)
    return k


# Started as root on behalf of a user, cilock runs the wrapped command as that user (SUDO_UID), not root. Every
# run, plain or traced, therefore works in a directory that user owns, and the plain build runs as that user
# too, so the baseline and the traced runs are the same build under the same identity.
RUN_UID = int(os.environ.get("SUDO_UID", os.getuid()))
RUN_GID = int(os.environ.get("SUDO_GID", os.getgid()))


def fresh_copy(src, dst):
    shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(src, dst, symlinks=True)
    if os.getuid() == 0 and RUN_UID != 0:
        subprocess.run(["chown", "-R", f"{RUN_UID}:{RUN_GID}", str(dst)], check=True)


def template(suite, name):
    return WORK / "templates" / suite.name / name


def workloads(suite, only=""):
    """The suite's workloads: those named in `only`, or all of them."""
    return [wl for wl in sorted(suite.glob("*.sh")) if not only or wl.stem in only.split(",")]


def setup(suite, only=""):
    """Build the input trees of the workloads that will run (all, or those named in `only`)."""
    for wl in workloads(suite, only):
        t = template(suite, wl.stem)
        stamp = t / ".tracebench-setup"
        digest = subprocess.run(["sha256sum", str(wl)], capture_output=True, text=True, check=True).stdout.split()[0]
        if stamp.exists() and stamp.read_text() == digest:
            continue
        shutil.rmtree(t, ignore_errors=True)
        t.mkdir(parents=True)
        subprocess.run(["bash", "-c", f"set -e; source {wl}; setup"], cwd=t, check=True)
        stamp.write_text(digest)
        print(f"setup {suite.name}/{wl.stem}")


PLAIN_AS_ROOT = False   # knockout "plain-as-root" only


def run_once(suite, wl, mode, binary, n):
    """One timed run on a fresh copy of the workload's input. Returns (wall, cpu, evidence), or the files written for a plain run."""
    run_dir = WORK / "runs" / f"{wl.stem}-{mode}-{n}"
    fresh_copy(template(suite, wl.stem), run_dir)
    outdir = WORK / "receipts" / f"{wl.stem}-{mode}-{n}"
    shutil.rmtree(outdir, ignore_errors=True)
    outdir.mkdir(parents=True)
    body = ["bash", "-c", f"set -e; source {wl}; run"]
    cmd = body if mode == "plain" else [str(binary), "run", "--step", "bench", *FLAGS, "-k", str(key()),
                                        "-o", str(outdir / "r.json"), "--", *body]
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.time() - 1   # coarse filesystem timestamps
    t0 = time.perf_counter()
    drop = mode == "plain" and os.getuid() == 0 and not PLAIN_AS_ROOT
    os.environ["TB_MODE"] = mode   # lets a diagnostic workload label what it records
    proc = subprocess.run(cmd, cwd=run_dir, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
                          user=RUN_UID if drop else None, group=RUN_GID if drop else None)
    wall = time.perf_counter() - t0
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)
    if proc.returncode != 0:
        sys.exit(f"{wl.stem}/{mode} run {n} failed (exit {proc.returncode}):\n{proc.stderr[-3000:]}")
    ev = written_files(run_dir, started) if mode == "plain" else evidence(outdir / "r.json", run_dir)
    shutil.rmtree(run_dir, ignore_errors=True)
    return wall, cpu, ev


MARKERS = {"exec_start": "Starting execute attestors stage", "exec_done": "Completed execute attestors stage"}


def phases(suite, wl, binary, plain_median):
    """Where one traced run spends its time. cilock's info log has stage markers but no timestamps, so
    each stderr line is stamped as it arrives. Seconds:
      before   start of cilock until the traced command starts (setup, pre-command attestors)
      command  the traced command; minus the plain build time this is the tracer's cost while running
      after    command exit until cilock exits (product hashing, finalize, signing, writing)
    """
    run_dir = WORK / "runs" / f"{wl.stem}-phases"
    fresh_copy(template(suite, wl.stem), run_dir)
    outdir = WORK / "receipts" / f"{wl.stem}-phases"
    shutil.rmtree(outdir, ignore_errors=True)
    outdir.mkdir(parents=True)
    flags = [f if f != "error" else "info" for f in FLAGS]
    t0 = time.perf_counter()
    proc = subprocess.Popen([str(binary), "run", "--step", "bench", *flags, "-k", str(key()), "-o", str(outdir / "r.json"),
                             "--", "bash", "-c", f"set -e; source {wl}; run"],
                            cwd=run_dir, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    seen = {}
    for line in proc.stderr:
        now = time.perf_counter() - t0
        for k, m in MARKERS.items():
            if m in line and k not in seen:
                seen[k] = now
    proc.wait()
    total = time.perf_counter() - t0
    shutil.rmtree(run_dir, ignore_errors=True)
    if "exec_start" not in seen or "exec_done" not in seen:
        return {"total": total, "note": "stage markers not found"}
    command = seen["exec_done"] - seen["exec_start"]
    return {"total": total, "before": seen["exec_start"], "command": command,
            "tracer_while_running": command - plain_median, "after": total - seen["exec_done"]}


def compare_once(suite, wls, bins, n_rounds, seed, pool=None):
    """One full compare of the suite: warm-up, then interleaved rounds in an order drawn from `seed`.
    Returns (rounds by workload, report by workload, fidelity ok). Each workload's base and candidate
    evidence is added to `pool`, for compare() to judge missing files over all replicates."""
    rng = random.Random(seed)
    rounds, report, all_ok = {}, {}, True
    for wl in wls:
        for mode in ("plain", "base", "cand"):          # warm-up: page cache, JIT of the toolchains
            run_once(suite, wl, mode, bins[mode], 0)
        rs, evs, truth = [], {"base": [], "cand": []}, None
        cpu = {"plain": [], "base": [], "cand": []}
        for n in range(1, n_rounds + 1):
            order = ["plain", "base", "cand"]
            rng.shuffle(order)
            row = {}
            for mode in order:
                wall, c, ev = run_once(suite, wl, mode, bins[mode], n)
                row[mode] = wall
                cpu[mode].append(c)
                if mode == "plain":
                    truth = ev if truth is None else truth & ev
                else:
                    evs[mode].append(ev)
            rs.append(row)
        ref = stable(evs["base"])
        base_gaps = set().union(*(e["gaps"] for e in evs["base"]))
        problems = sorted({p for e in evs["cand"] for p in fidelity(ref, e, base_gaps, alone=False)})
        if pool is not None:
            for m in ("base", "cand"):
                pool.setdefault(wl.stem, {"base": [], "cand": []})[m].extend(evs[m])
        all_ok &= not problems
        rounds[wl.stem] = rs
        med = {m: statistics.median(r[m] for r in rs) for m in ("plain", "base", "cand")}
        ph = {m: phases(suite, wl, bins[m], med["plain"]) for m in ("base", "cand")}
        rec = {m: statistics.median(recall(e["products"], truth) for e in evs[m]) for m in ("base", "cand")}
        mats = {m: statistics.median(len(e["materials"]) for e in evs[m]) for m in ("base", "cand")}
        report[wl.stem] = {"wall_median": med, "phases": ph, "cpu_median": {m: statistics.median(v) for m, v in cpu.items()},
                           "overhead_base": med["base"] / med["plain"], "overhead_cand": med["cand"] / med["plain"],
                           "fidelity_problems": problems, "rounds": rs, "written_files": len(truth),
                           "product_recall": rec, "materials_median": mats,
                           "reference": {"cmdlines": len(ref["cmdlines"]), "products": len(ref["products"]),
                                         "materials": len(ref["materials"]), "processes": ref["processes"],
                                         "absent_loo": {k: ref[k + "_absent_loo"] for k in ("products", "materials", "subjects")},
                                         "changed_loo": {k: ref[k + "_changed_loo"] for k in ("products", "materials", "subjects")}}}
        print(f"{wl.stem:12} plain {med['plain']:6.2f}s  base {med['base']:6.2f}s ({report[wl.stem]['overhead_base']:.2f}x)"
              f"  cand {med['cand']:6.2f}s ({report[wl.stem]['overhead_cand']:.2f}x)  fidelity {'ok' if not problems else 'FAIL'}",
              flush=True)
        print(f"    product recall vs the {len(truth)} files the untraced build wrote: base {rec['base']:.1%}"
              f"  cand {rec['cand']:.1%}   materials base {mats['base']:.0f}  cand {mats['cand']:.0f}", flush=True)
        for m in ("base", "cand"):
            x = ph[m]
            if "command" in x:
                print(f"    {m:4} phases: before {x['before']:5.2f}s  command {x['command']:6.2f}s"
                      f" (tracer {x['tracer_while_running']:+5.2f}s)  after {x['after']:5.2f}s  total {x['total']:6.2f}s")
        if any(any(ref[k + "_absent_loo"]) or any(ref[k + "_changed_loo"]) for k in ("products", "materials", "subjects")):
            print(f"    baseline runs vary: held to the others they miss {report[wl.stem]['reference']['absent_loo']}"
                  f" and change {report[wl.stem]['reference']['changed_loo']}", flush=True)
        for p in problems:
            print(f"    {p}")
    return rounds, report, all_ok


def compare(args):
    """REPLICATES independent compares of the suite, combined by replicated()."""
    suite = pathlib.Path(args.suite).resolve()
    setup(suite, args.only)
    wls = workloads(suite, args.only)
    bins = {"base": pathlib.Path(args.base).resolve(), "cand": pathlib.Path(args.cand).resolve(), "plain": None}
    reps, pool = [], {}
    for i, seed in enumerate(replicate_seeds(args.seed, args.replicates), 1):
        print(f"--- replicate {i}/{args.replicates} (round-order seed {seed})", flush=True)
        rounds, report, ok = compare_once(suite, wls, bins, args.rounds, seed, pool)
        v = decide(rounds, ok)
        print(f"replicate {i}: score {v['score']:.3f}  95% CI [{v['ci'][0]:.3f}, {v['ci'][1]:.3f}]"
              f"  -> {v['decision']}", flush=True)
        reps.append({"seed": seed, "verdict": v, "workloads": report})
    # Missing files and changed digests, judged once over every replicate's runs (see set_findings()), with
    # SET_ALPHA split over every permutation test the compare makes, so the permutation tests' A/A false-reject
    # rate stays at most SET_ALPHA however many workloads the suite has. The strict rule is outside that bound.
    findings = {w: set_findings(evs["base"], evs["cand"]) for w, evs in pool.items()}
    tests = sum(1 for fs in findings.values() for _, p in fs if p is not None)
    # Half of SET_ALPHA for these tests, half for an escalated second stage, if any.
    alpha = SET_ALPHA / 2 / max(tests, 1)
    # A Monte Carlo p is at least 1 / (draws + 1). Over enough tests alpha falls under that and no p could
    # reject (Codex review of #15585, round 5), so redraw with enough splits (FLOOR_SHARES). How many tests
    # there are does not depend on the draws.
    draws = max(PERMUTATIONS, math.ceil(FLOOR_SHARES / alpha))
    if draws > PERMUTATIONS:
        findings = {w: set_findings(evs["base"], evs["cand"], draws=draws) for w, evs in pool.items()}
    # A workload set_findings() escalates, and that nothing above rejects, is not decided at this size: it is
    # extended to ESCALATE_RUNS a side and judged again with the other half, over STAGE2_TESTS per workload.
    holes = {}
    for w, evs in pool.items():
        kind = _Kind(evs["base"] + evs["cand"], "materials")
        n = len(evs["base"])
        p, total = _hole_p(kind, list(range(n)), list(range(n, n + len(evs["cand"]))), 7)
        per_run = _hole_ranks(kind, list(range(n + len(evs["cand"]))))[1]
        holes[w] = {"p": p, "base": [per_run[j] for j in range(n)], "cand": [per_run[j] for j in range(n, n + len(evs["cand"]))]}
    escalated = {}
    stage2_alpha = SET_ALPHA / 2 / (STAGE2_TESTS * max(len(pool), 1))
    # Enough draws for that share too.
    stage2_draws = max(PERMUTATIONS, math.ceil(FLOOR_SHARES / stage2_alpha))
    for w, fs in findings.items():
        # So is one whose tests could not reject at this size whatever the runs held: the smallest exact p
        # is 1 / C(runs, candidate runs), 1/252 at 5 a side, above a share of 0.0025. Without this a
        # candidate recording nothing, which has no holes, passed (Codex review of #15585, round 6).
        n_base, n_cand = len(pool[w]["base"]), len(pool[w]["cand"])
        undecidable = (math.comb(n_base + n_cand, n_cand) * alpha < 1
                       and any(p is not None and p <= ESCALATE_P for _, p in fs))
        if (undecidable or any(m == ESCALATE for m, _ in fs)) and not judge_findings(fs, alpha):
            began, have = time.perf_counter(), len(pool[w]["cand"])
            more = max(ESCALATE_RUNS - have, 0)
            print(f"{w}: candidate runs nest with fewer runs than honest splits do; extending to {ESCALATE_RUNS} runs a side"
                  f" ({more} more rounds)", flush=True)
            if more:
                wl = next(x for x in wls if x.stem == w)
                compare_once(suite, [wl], bins, more, random.Random(w).randrange(1 << 30), pool)
            escalated[w] = {"runs": len(pool[w]["cand"]), "extra_seconds": round(time.perf_counter() - began, 1)}
    if escalated:
        for w in escalated:
            evs = pool[w]
            # Every run collected, the extension's included, still answers to the per-run strict checks
            # (exit code, gaps, digests, counts) against the whole baseline (Codex review of #15585).
            ref, gaps = stable(evs["base"]), set().union(*(e["gaps"] for e in evs["base"]))
            strict = sorted({p for e in evs["cand"] for p in fidelity(ref, e, gaps, alone=False)})
            findings[w] = [(p, None) for p in strict] + set_findings(evs["base"], evs["cand"], escalated=True,
                                                                     draws=stage2_draws)
    pooled = {}
    for w, evs in pool.items():
        a = stage2_alpha if w in escalated else alpha
        ps = [p for _, p in findings[w] if p is not None]
        if ps:
            print(f"{w}: {len(ps)} pooled tests over {len(evs['cand'])} candidate runs, smallest p {min(ps):.2g}"
                  f" (alpha {a:.2g})", flush=True)
        probs = judge_findings(findings[w], a)
        if probs:
            pooled[w] = probs
            print(f"{w}: over all {len(evs['cand'])} candidate runs, fidelity FAIL (alpha {a:.2g})", flush=True)
            for p in probs:
                print(f"    {p}", flush=True)
    decision = replicated([r["verdict"]["decision"] for r in reps])
    verdict = {"decision": "REJECT-FIDELITY" if pooled else decision,
               "score": _geomean([r["verdict"]["score"] for r in reps]),
               "replicates": [r["verdict"] for r in reps], "pooled_fidelity_problems": pooled,
               "escalated": escalated, "stage2_alpha": stage2_alpha, "material_holes": holes,
               "pooled_tests": {w: [[m, p] for m, p in fs if p is not None] for w, fs in findings.items()}}
    result = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "suite": suite.name,
              "base": str(bins["base"]), "cand": str(bins["cand"]), "rounds": args.rounds, "flags": FLAGS,
              "max_attestation_bytes": os.environ["CILOCK_MAX_ATTESTATION_BYTES"],
              "machine": os.uname().release, "verdict": verdict, "replicates": reps}
    print(f"\nreplicates {[r['verdict']['decision'] for r in reps]}  score (geomean of replicates)"
          f" {verdict['score']:.3f}  -> {verdict['decision']}")
    if args.out:
        pathlib.Path(args.out).write_text(json.dumps(result, indent=1, default=list))
    hist = WORK / "history.jsonl"
    with hist.open("a") as f:
        f.write(json.dumps({k: result[k] for k in ("time", "suite", "base", "cand", "rounds", "verdict")}, default=list) + "\n")
    return 0 if verdict["decision"] in ("ACCEPT", "NO-CHANGE") else 1


def profile(args):
    suite = pathlib.Path(args.suite).resolve()
    args.bin = str(pathlib.Path(args.bin).resolve())  # the run below has its own cwd
    setup(suite, args.workload)
    wl = suite / f"{args.workload}.sh"
    prof = WORK / f"profile-{args.workload}.pprof"
    run_dir = WORK / "runs" / f"{wl.stem}-profile"
    fresh_copy(template(suite, wl.stem), run_dir)
    out = WORK / "receipts" / f"{wl.stem}-profile"
    shutil.rmtree(out, ignore_errors=True)  # cilock refuses an outfile that already exists
    out.mkdir(parents=True)
    subprocess.run([args.bin, "run", "--step", "bench", *FLAGS, "-k", str(key()), "-o", str(out / "r.json"),
                    "--debug-cpu-profile-file", str(prof), "--", "bash", "-c", f"set -e; source {wl}; run"],
                   cwd=run_dir, check=True, stdout=subprocess.DEVNULL,
                   stderr=None if os.environ.get("TB_STDERR") else subprocess.DEVNULL)
    for f in out.iterdir():
        f.chmod(0o644)  # the run is root's; the receipt is for whoever reads the profile
    subprocess.run(["go", "tool", "pprof", "-top", "-nodecount=40", args.bin, str(prof)], check=True)
    print(f"profile: {prof}")


KNOCKOUTS = {
    # Each switches one component off for a diagnosis, never for a verdict: a knock-out run
    # records less, so it only answers "is the build waiting on this?".
    "fanotify-off": {"CILOCK_FANOTIFY": "off"},
    "no-sched-switch": {"CILOCK_DEV_BPF_SKIP_PROGRAMS": "tp_btf_sched_switch"},
    "no-rw-probes": {"CILOCK_DEV_BPF_SKIP_PROGRAMS": ",".join(
        f"{k}_{s}_x64" for s in ("read", "write", "pread64", "pwrite") for k in ("kprobe", "kretprobe")) + ",kprobe_close_x64"},
    "no-mmap-mprotect": {"CILOCK_DEV_BPF_SKIP_PROGRAMS": "kprobe_mmap_x64,kprobe_mprotect_x64"},
    "no-file-open-lsm": {"CILOCK_DEV_BPF_SKIP_PROGRAMS": "fentry_security_file_open"},
    # Every probe except openat, exec, fork and prctl (the root bootstrap): the floor of the eBPF tracer.
    "minimal-probes": {"CILOCK_DEV_BPF_SKIP_PROGRAMS": ",".join([
        "kprobe_unlinkat_x64", "kprobe_renameat2_x64", "kprobe_renameat_x64", "kprobe_fchmodat_x64",
        "kprobe_mmap_x64", "kprobe_write_x64", "kprobe_pwrite_x64", "kprobe_socket_x64", "kprobe_connect_x64",
        "kprobe_bind_x64", "kretprobe_connect_x64", "kprobe_security_socket_sendmsg", "fentry_security_file_open",
        "tp_btf_sched_switch", "kprobe_close_x64",
        *(f"{k}_{s}_x64" for s in ("read", "pread64") for k in ("kprobe", "kretprobe")),
        *(f"kprobe_{s}_x64" for s in ("ptrace", "memfd_create", "mount", "mprotect", "setsid", "setns",
                                       "init_module", "finit_module", "clone", "clone3", "dup2", "dup3",
                                       "copy_file_range", "splice", "sendfile", "sendfile64"))]),
                       "CILOCK_FANOTIFY": "off"},
    # Go runtime settings for cilock itself (diagnosis: does GC cost the build anything?).
    "gogc-400": {"GOGC": "400", "GOMEMLIMIT": "8GiB"},
    "gogc-off-8g": {"GOGC": "off", "GOMEMLIMIT": "8GiB"},
    # Not knock-outs of a probe: cilock without --trace, and the untraced build run as root (traced builds
    # run as root; the plain baseline drops to an unprivileged user). Handled in run_once.
    "untraced": {},
    "plain-as-root": {},
}


def knockout(args):
    """Median wall of one workload traced as-is and with each knock-out, interleaved. Diagnosis only."""
    suite = pathlib.Path(args.suite).resolve()
    setup(suite, args.workload)
    wl = suite / f"{args.workload}.sh"
    binary = pathlib.Path(args.bin).resolve()
    names = ["plain", "as-is", *KNOCKOUTS]
    times = {n: [] for n in names}
    for r in range(args.rounds):
        order = names[:]
        random.shuffle(order)
        for n in order:
            global FLAGS, PLAIN_AS_ROOT
            env = KNOCKOUTS.get(n, {})
            saved = {k: os.environ.get(k) for k in env}
            saved_flags = FLAGS
            os.environ.update(env)
            if n == "untraced":
                FLAGS = [f for f in FLAGS if f not in ("--trace", "--capture-mode", "trace", "trace:ebpf", "trace:ptrace")]
            PLAIN_AS_ROOT = n == "plain-as-root"
            try:
                mode = "plain" if n in ("plain", "plain-as-root") else "cand"
                wall, _, _ = run_once(suite, wl, mode, binary, f"ko{r}-{n}")
            finally:
                FLAGS, PLAIN_AS_ROOT = saved_flags, False
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
            times[n].append(wall)
    base = sorted(times["plain"])[len(times["plain"]) // 2]
    for n in names:
        m = sorted(times[n])[len(times[n]) // 2]
        print(f"{args.workload:12s} {n:16s} median {m:7.2f}s  {m / base:6.2f}x plain")


def bpfstats(args):
    """Kernel time per BPF program during one traced run (kernel.bpf_stats_enabled). Diagnosis only.
    cilock's programs exist only while it runs, so the counters are sampled until the run ends."""
    import threading
    suite = pathlib.Path(args.suite).resolve()
    setup(suite, args.workload)
    wl = suite / f"{args.workload}.sh"
    binary = pathlib.Path(args.bin).resolve()
    knob = pathlib.Path("/proc/sys/kernel/bpf_stats_enabled")
    before = knob.read_text().strip()
    seen, done = {}, threading.Event()

    def sample():
        while not done.is_set():
            out = subprocess.run(["bpftool", "prog", "show", "--json"], capture_output=True, text=True).stdout
            for p in json.loads(out or "[]"):
                if "run_cnt" in p:
                    seen[(p["id"], p.get("name", "?"))] = (p["run_cnt"], p["run_time_ns"])
            done.wait(0.2)

    knob.write_text("1")
    t = threading.Thread(target=sample)
    t.start()
    try:
        wall, _, _ = run_once(suite, wl, "cand", binary, "bpfstats")
    finally:
        done.set()
        t.join()
        knob.write_text(before)
    rows = sorted(((ns, cnt, name) for (_, name), (cnt, ns) in seen.items() if cnt), reverse=True)
    print(f"{args.workload}: traced wall {wall:.2f}s; kernel time in BPF programs (all CPUs):")
    for ns, cnt, name in rows[:25]:
        print(f"  {name:28s} {cnt:>10,} runs  {ns / 1e6:9.1f} ms  {ns / cnt:8.0f} ns/run")
    print(f"  {'total':28s} {sum(r[1] for r in rows):>10,} runs  {sum(r[0] for r in rows) / 1e6:9.1f} ms")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("setup"); s.add_argument("--suite", required=True)
    c = sub.add_parser("compare")
    c.add_argument("--base", required=True); c.add_argument("--cand", required=True)
    c.add_argument("--suite", required=True); c.add_argument("--rounds", type=int, default=7)
    c.add_argument("--only", default=""); c.add_argument("--out", default="")
    c.add_argument("--seed", type=int, default=None, help="round-order seed of replicate 1 (default: fresh)")
    c.add_argument("--replicates", type=int, default=REPLICATES,
                   help="independent compares; fewer than REPLICATES can never ACCEPT (diagnosis only)")
    c.add_argument("--tracer", choices=("ebpf", "ptrace"), default="ebpf")
    k = sub.add_parser("knockout"); k.add_argument("--bin", required=True); k.add_argument("--suite", required=True)
    k.add_argument("--workload", required=True); k.add_argument("--rounds", type=int, default=5)
    p = sub.add_parser("profile")
    p.add_argument("--bin", required=True); p.add_argument("--suite", required=True)
    p.add_argument("--workload", required=True)
    b = sub.add_parser("bpfstats")
    b.add_argument("--bin", required=True); b.add_argument("--suite", required=True)
    b.add_argument("--workload", required=True)
    args = ap.parse_args()
    if args.cmd == "bpfstats":
        bpfstats(args)
    elif args.cmd == "setup":
        setup(pathlib.Path(args.suite).resolve())
    elif args.cmd == "compare":
        set_tracer(args.tracer)
        sys.exit(compare(args))
    elif args.cmd == "knockout":
        knockout(args)
    else:
        profile(args)


if __name__ == "__main__":
    main()
