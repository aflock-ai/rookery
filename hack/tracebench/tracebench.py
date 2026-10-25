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
           "processes": totals.get("processes", 0), "execs": totals.get("execs", 0)}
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
    timestamps in a log) is noise, and the gate does not hold a candidate to it."""
    ref = {"exitcode": runs[0]["exitcode"]}
    for k in ("cmdlines", "programs"):
        ref[k] = set.intersection(*(r[k] for r in runs))
    for k in ("products", "materials", "subjects"):
        first = runs[0].get(k, {})
        ref[k] = {p: d for p, d in first.items() if all(r.get(k, {}).get(p) == d for r in runs[1:])}
        # A path every baseline run recorded must be recorded, even when its digest varies between runs.
        ref[k + "_present"] = set.intersection(*(set(r.get(k, {})) for r in runs))
    for k in ("processes", "execs"):
        ref[k] = min(r[k] for r in runs)
    return ref


def fidelity(ref, cand, base_gaps):
    """Problems with a candidate receipt against the baseline reference. Empty means it passes."""
    problems = []
    if cand["exitcode"] != ref["exitcode"]:
        problems.append(f"exit code {cand['exitcode']} != {ref['exitcode']}")
    for k in ("cmdlines", "programs"):
        missing = ref[k] - cand[k]
        if missing:
            problems.append(f"{k} missing {len(missing)}: {sorted(missing)[:3]}")
    for k in ("products", "materials", "subjects"):
        got = cand.get(k, {})
        bad = [p for p, d in ref.get(k, {}).items() if got.get(p) != d]
        if bad:
            problems.append(f"{k} missing or changed {len(bad)}: {sorted(bad)[:3]}")
        # Present means recorded WITH a digest: an entry that stopped being hashed is not evidence.
        absent = sorted(p for p in ref.get(k + "_present", set()) - set(bad) if not got.get(p))
        if absent:
            problems.append(f"{k} missing or without a digest {len(absent)}: {absent[:3]}")
    new_gaps = cand["gaps"] - base_gaps
    if new_gaps:
        problems.append(f"new coverage gap {sorted(new_gaps)}")
    for k in ("processes", "execs"):
        if cand[k] < ref[k]:
            problems.append(f"{k} {cand[k]} < {ref[k]}")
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


def compare_once(suite, wls, bins, n_rounds, seed):
    """One full compare of the suite: warm-up, then interleaved rounds in an order drawn from `seed`.
    Returns (rounds by workload, report by workload, fidelity ok)."""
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
        problems = sorted({p for e in evs["cand"] for p in fidelity(ref, e, base_gaps)})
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
                                         "materials": len(ref["materials"]), "processes": ref["processes"]}}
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
        for p in problems:
            print(f"    {p}")
    return rounds, report, all_ok


def compare(args):
    """REPLICATES independent compares of the suite, combined by replicated()."""
    suite = pathlib.Path(args.suite).resolve()
    setup(suite, args.only)
    wls = workloads(suite, args.only)
    bins = {"base": pathlib.Path(args.base).resolve(), "cand": pathlib.Path(args.cand).resolve(), "plain": None}
    reps = []
    for i, seed in enumerate(replicate_seeds(args.seed, args.replicates), 1):
        print(f"--- replicate {i}/{args.replicates} (round-order seed {seed})", flush=True)
        rounds, report, ok = compare_once(suite, wls, bins, args.rounds, seed)
        v = decide(rounds, ok)
        print(f"replicate {i}: score {v['score']:.3f}  95% CI [{v['ci'][0]:.3f}, {v['ci'][1]:.3f}]"
              f"  -> {v['decision']}", flush=True)
        reps.append({"seed": seed, "verdict": v, "workloads": report})
    verdict = {"decision": replicated([r["verdict"]["decision"] for r in reps]),
               "score": _geomean([r["verdict"]["score"] for r in reps]),
               "replicates": [r["verdict"] for r in reps]}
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
