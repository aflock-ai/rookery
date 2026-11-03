#!/usr/bin/env python3
"""tracecheck: run scenario cases under cilock and score them against their own manifests (HARNESS-tbharn.md).

  tracecheck.py build  [--variants ...]                      build scenarios/bin/<variant>/scen on this Linux host
  tracecheck.py run    --split dev --case ID|--family F --seed S --cilock BIN --out DIR [--variant V] [--layout host]
                       [--column NAME] [--range dev|sealed] [--keep-work]
  tracecheck.py score  --manifest M --trace T [--nonce HEX] [--exit N]
  tracecheck.py report RUNS_DIR
  tracecheck.py ci     --cilock BIN --out DIR                 the <=10 min DEV subset (host layout only)

Runs as root on a Linux host with eBPF (never on a laptop). Layouts and conditions are registries other modules fill:
  layouts.register(name, fn)    fn(argv, cilock, out_dir, opts) -> argv to exec on the host
  conditions.register(name, cm) cm(params) -> context manager applied around the traced run
"""
import argparse
import contextlib
import glob
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import manifest  # noqa: E402
import oracle  # noqa: E402

VARIANTS = {
    "glibc-dynamic": ["gcc", "-O1", "-Wall", "-pthread"],
    "glibc-static": ["gcc", "-O1", "-Wall", "-pthread", "-static"],
    "musl-static": ["musl-gcc", "-O1", "-Wall", "-static", "-idirafter", "/usr/include"],
    "musl-dynamic": ["musl-gcc", "-O1", "-Wall", "-idirafter", "/usr/include"],
    "ia32": ["gcc", "-O1", "-Wall", "-pthread", "-m32", "-D_FILE_OFFSET_BITS=64"],
}
CORE_FAMILIES = ["open-family", "libc-matrix", "io-uring", "file-handle", "proc-shapes", "rw-identity", "paths", "content",
                 "attach-races", "clocks", "exec-indirect", "swap-identity", "hash-replace"]
OUTSIDE_FAMILIES = {"hash-replace"}
LIBC_VARIANTS = ["glibc-dynamic", "glibc-static", "musl-static", "musl-dynamic", "ia32"]

LAYOUTS = {}
CONDITIONS = {}
HARD_COUNTS = oracle.HARD_COUNTS
# What must match for a saved verdict to stand for a requested run (reusable).
REUSE_KEYS = ("case", "family", "seed", "range", "cilock_sha256", "scen_sha256", "capture", "variant", "column")


def register_layout(name, fn):
    LAYOUTS[name] = fn


def register_condition(name, cm):
    CONDITIONS[name] = cm


def _host_layout(argv, cilock, out_dir, opts):
    key = opts["key"]
    return [cilock, "run", "--offline", "-s", "build", "-k", key, "-a", "environment", "--trace",
            "--capture-mode", opts.get("capture", "trace:ebpf"), "--material-manifest", "-o", os.path.join(out_dir, "att.json"), "--"] + argv


register_layout("host", _host_layout)
register_condition("none", lambda params: contextlib.nullcontext())


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def cmd_build(args):
    src = os.path.join(HERE, "scenarios", "scen.c")
    built = {}
    for v in args.variants:
        out = os.path.join(HERE, "scenarios", "bin", v)
        os.makedirs(out, exist_ok=True)
        cc = VARIANTS[v] + ["-o", os.path.join(out, "scen"), src]
        r = subprocess.run(cc, capture_output=True, text=True)
        built[v] = {"ok": r.returncode == 0, "cmd": " ".join(cc), "stderr": r.stderr[-2000:]}
        print(f"{v}: {'ok' if r.returncode == 0 else 'FAILED'}")
        if r.returncode:
            print(r.stderr[-2000:])
    json.dump(built, open(os.path.join(HERE, "scenarios", "bin", "built.json"), "w"), indent=1)
    return 0 if all(b["ok"] for b in built.values()) else 1


def ensure_key(out_dir):
    key = os.path.join(out_dir, "key.pem")
    if not os.path.exists(key):
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", key], check=True, capture_output=True)
    return key


def load_split(name):
    return json.load(open(os.path.join(HERE, "splits", f"{name}.json")))


def read_need(work):
    p = os.path.join(work, ".need")
    if not os.path.exists(p):
        return []
    return [line.rstrip("\n").split("\t") for line in open(p) if line.strip()]


OUTSIDE_WRITER = (
    "import os, sys, time\n"
    "target, delay, work = sys.argv[1], float(sys.argv[2]), sys.argv[3]\n"
    "t0 = time.time()\n"
    "while not os.path.exists(os.path.join(work, '.outside-go')):\n"
    "    if time.time() - t0 > 60:\n"
    "        sys.exit(1)\n"
    "    time.sleep(0.01)\n"
    "time.sleep(delay)\n"
    "with open(target, 'wb') as f:\n"
    "    f.write(os.urandom(4096))\n"
    "open(os.path.join(work, '.outside-done'), 'w').close()\n")


def start_needs(needs, work, env):
    """Harness-side actors the scenario asked for (untraced: started outside cilock)."""
    procs = []
    for n in needs:
        if n[0] == "outside-writer":
            target = os.path.join(work, n[1])
            delay = int(n[2]) / 1000.0
            # waits until the traced scenario is running (.outside-go), writes after the delay, then says so
            # (.outside-done) for the scenario's final read; it exits 1 when the scenario never started
            procs.append(subprocess.Popen([sys.executable, "-c", OUTSIDE_WRITER, target, str(delay), work]))
        elif n[0] == "pre-attach-child":
            target = os.path.join(work, n[1])
            procs.append(subprocess.Popen([sys.executable, "-c",
                                           "import sys,time; [open(sys.argv[1],'rb').read() or time.sleep(0.05) for _ in range(60)]", target]))
    return procs


def run_case(case_id, family, seed, cilock, out_dir, variant="glibc-dynamic", layout="host", column=None,
             rng="dev", conditions=(), keep_work=False, scen_bin=None, capture="trace:ebpf"):
    # cilock and the scenario run with cwd=work: every path they are handed must not depend on the caller's cwd
    cilock, out_dir = os.path.abspath(cilock), os.path.abspath(out_dir)
    if os.path.isdir(out_dir) and os.listdir(out_dir):
        # a verdict, fragments or a failure marker there belong to an earlier attempt; mixing them into this run's
        # evidence could fail it or make it look like the earlier one
        raise SystemExit(f"{out_dir} already holds an earlier attempt's artifacts; use a fresh --out")
    os.makedirs(out_dir, exist_ok=True)
    scen = os.path.abspath(scen_bin or os.path.join(HERE, "scenarios", "bin", variant, "scen"))
    work = tempfile.mkdtemp(prefix="tc-", dir=os.environ.get("TRACECHECK_WORKROOT", "/var/tmp"))
    # a directory outside the workspace and every scratch root, for files a tracer may stop watching once hashed;
    # made only for the families that use it
    outside = ""
    if family in OUTSIDE_FAMILIES:
        outside_root = os.environ.get("TRACECHECK_OUTSIDEROOT", "/var/cache/tracecheck")
        os.makedirs(outside_root, exist_ok=True)
        outside = tempfile.mkdtemp(prefix="tc-", dir=outside_root)
    nonce = secrets.token_hex(32)
    mpath = os.path.join(out_dir, "manifest.json")
    env = dict(os.environ, TRACECHECK_SEED=str(seed), TRACECHECK_RANGE=rng, TRACECHECK_WORK=work, TRACECHECK_OUTSIDE=outside, TRACECHECK_MANIFEST=mpath,
               TRACECHECK_NONCE=nonce, TRACECHECK_VARIANT=variant)
    meta = {"case": case_id, "family": family, "seed": seed, "variant": variant, "layout": layout, "column": column or os.uname().release,
            "range": rng, "conditions": list(conditions), "capture": capture, "cilock": cilock, "cilock_sha256": sha256_file(cilock), "kernel": os.uname().release,
            "scen_sha256": sha256_file(scen), "pid_level": pid_level() if layout == "host" else None, "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    prep = subprocess.run([scen, family, "prep"], env=env, capture_output=True, text=True)
    meta["prep"] = {"exit": prep.returncode, "stderr": prep.stderr[-2000:]}
    if prep.returncode:
        meta["error"] = "prep failed"
        if outside:
            shutil.rmtree(outside, ignore_errors=True)
        json.dump(meta, open(os.path.join(out_dir, "meta.json"), "w"), indent=1)
        v = {"case": case_id, "family": family, "column": meta["column"], "verdict": "ERROR", "counts": {}, "error": "prep failed"}
        json.dump(v, open(os.path.join(out_dir, "verdict.json"), "w"), indent=1)
        return v
    key = ensure_key(os.path.dirname(out_dir.rstrip("/")) or out_dir)
    argv = LAYOUTS[layout]([scen, family, "run"], cilock, out_dir, {"key": key, "capture": capture})
    needs = start_needs(read_need(work), work, env)
    with contextlib.ExitStack() as stack:
        for c in conditions:
            stack.enter_context(CONDITIONS[c]({"seed": seed, "out": out_dir}))
        t0 = time.time()
        r = subprocess.run(argv, env=env, capture_output=True, text=True, cwd=work)
        meta["wall_s"] = round(time.time() - t0, 3)
    for pr in needs:
        try:
            pr.wait(timeout=30)
        except subprocess.TimeoutExpired:
            pr.kill()
            pr.wait()
        if pr.returncode:  # an actor that did not do its part leaves the scenario short of what it declares
            meta.setdefault("needs_failed", []).append(pr.returncode)
    open(os.path.join(out_dir, "cilock.stderr"), "w").write(r.stderr)
    open(os.path.join(out_dir, "cilock.stdout"), "w").write(r.stdout)
    meta["exit"] = r.returncode
    att = os.path.join(out_dir, "att.json")
    time.sleep(0.2)  # late child fragments (daemonized children) land after the root exits
    try:
        m = manifest.load(mpath)
        if m.get("nonce") != nonce:
            raise manifest.ManifestError("manifest nonce does not match this run")
        m["case"] = case_id
        m = manifest.sign(m, nonce)
        json.dump(m, open(mpath, "w"), indent=1)
        failed = child_failures(mpath) + len(meta.get("needs_failed", []))
        if failed:
            raise manifest.ManifestError(f"{failed} scenario failure(s) (a child that exited badly, a daemon fragment that never "
                                         f"came, or a declared access the program could not perform): the manifest is short")
    except (manifest.ManifestError, FileNotFoundError, ValueError) as e:
        meta["error"] = f"manifest: {e}"
        json.dump(meta, open(os.path.join(out_dir, "meta.json"), "w"), indent=1)
        v = {"case": case_id, "family": family, "column": meta["column"], "verdict": "ERROR", "counts": {}, "error": meta["error"]}
        json.dump(v, open(os.path.join(out_dir, "verdict.json"), "w"), indent=1)
        return v
    env_doc = json.load(open(att)) if os.path.exists(att) else None
    v = oracle.score(m, env_doc, json.load(open(os.path.join(HERE, "dims.json"))), {"exit": r.returncode, "attestation_present": env_doc is not None,
                     "pid_level": meta["pid_level"]}, inventories=oracle.load_inventories(att))
    v.update({"case": case_id, "column": meta["column"], "variant": variant, "layout": layout, "conditions": list(conditions)})
    json.dump(v, open(os.path.join(out_dir, "verdict.json"), "w"), indent=1)
    json.dump(meta, open(os.path.join(out_dir, "meta.json"), "w"), indent=1)
    if not keep_work:
        shutil.rmtree(work, ignore_errors=True)
        if outside:
            shutil.rmtree(outside, ignore_errors=True)
    return v


def cmd_run(args):
    if args.case:
        split = load_split(args.split)
        c = next(x for x in split["cases"] if x["id"] == args.case)
        family, seed = c["family"], c["seed"]
    else:
        family, seed = args.family, args.seed
    case_id = args.case or f"{args.split}/{family}/seed{seed}"
    v = run_case(case_id, family, seed, args.cilock, args.out, variant=args.variant, layout=args.layout, column=args.column, rng=args.range,
                 conditions=args.condition or (), keep_work=args.keep_work, capture=args.capture)
    print(json.dumps({k: v.get(k) for k in ("case", "verdict", "counts", "lineage", "run", "error")}, indent=1))
    return 0 if v["verdict"] in ("PASS", "PASS_GAP") else 1


def cmd_score(args):
    # a run the harness rejected stays rejected: re-scoring cannot recover what the run did not observe
    meta_path = os.path.join(os.path.dirname(os.path.abspath(args.manifest)), "meta.json")
    meta = json.load(open(meta_path)) if os.path.exists(meta_path) else {}
    if meta.get("error") or child_failures(args.manifest):
        print(json.dumps({"verdict": "ERROR", "counts": {}, "error": meta.get("error") or "scenario failures recorded"}, indent=1))
        return 1
    m = manifest.load(args.manifest, args.nonce)
    env_doc = json.load(open(args.trace)) if args.trace and os.path.exists(args.trace) else None
    # the inventory sidecars beside the attestation, as run_case and rescore_dir load them
    inv = oracle.load_inventories(args.trace) if args.trace else None
    v = oracle.score(m, env_doc, json.load(open(os.path.join(HERE, "dims.json"))), {"exit": args.exit, "attestation_present": env_doc is not None},
                     inventories=inv)
    print(json.dumps(v, indent=1))
    return 0


def rescore_one(d, dims=None):
    """Re-score one run dir (manifest.json + att.json + meta.json) with the current oracle and dims.json, write and
    return the verdict. A harness failure stays one and is returned unchanged; an unreadable dir returns None."""
    dims = dims if dims is not None else json.load(open(os.path.join(HERE, "dims.json")))
    mpath = os.path.join(d, "manifest.json")
    try:
        m = json.load(open(mpath))
        meta = json.load(open(os.path.join(d, "meta.json")))
        old = json.load(open(os.path.join(d, "verdict.json")))
    except (OSError, ValueError):
        return None
    if old.get("verdict") == "ERROR":
        return old  # a harness failure stays one: re-scoring cannot recover what the run did not observe
    if meta.get("error") or child_failures(mpath):
        # the run says it failed, whatever verdict was saved beside it: that is an ERROR, persisted
        v = {"verdict": "ERROR", "counts": {}, "error": meta.get("error") or "scenario failures recorded"}
        v.update({k: old[k] for k in ("case", "family", "column", "variant", "layout", "conditions", "superseded") if k in old})
        json.dump(v, open(os.path.join(d, "verdict.json"), "w"), indent=1)
        return v
    att = os.path.join(d, "att.json")
    env_doc = json.load(open(att)) if os.path.exists(att) else None
    v = oracle.score(m, env_doc, dims, {"exit": meta.get("exit"), "attestation_present": env_doc is not None,
                                        "pid_level": meta.get("pid_level")},
                     inventories=oracle.load_inventories(att))
    for k in ("case", "column", "variant", "layout", "conditions", "family", "superseded"):
        if k in old:
            v[k] = old[k]
    json.dump(v, open(os.path.join(d, "verdict.json"), "w"), indent=1)
    return v


def rescore_dir(runs_dir):
    """Re-score every run dir with the current oracle; no re-run. Returns how many were re-scored."""
    dims = json.load(open(os.path.join(HERE, "dims.json")))
    n = 0
    for mpath in sorted(glob.glob(os.path.join(runs_dir, "**", "manifest.json"), recursive=True)):
        v = rescore_one(os.path.dirname(mpath), dims)
        if v is not None and v.get("verdict") != "ERROR":
            n += 1
    return n


def reused_verdict(out):
    """The verdict a reusable run dir stands for now: its evidence scored by the current oracle and dims.json, so a
    changed scoring rule never lets an old PASS stand. Evidence that cannot be read scores nothing: ERROR (rerun it
    with --rerun-errors), never the saved verdict."""
    v = rescore_one(out)
    if v is not None:
        return v
    try:
        old = json.load(open(os.path.join(out, "verdict.json")))
    except (OSError, ValueError):
        old = {}
    v = {"verdict": "ERROR", "counts": {}, "error": "cached evidence unreadable: not rescored"}
    v.update({k: old[k] for k in ("case", "family", "column", "variant", "layout", "conditions") if k in old})
    json.dump(v, open(os.path.join(out, "verdict.json"), "w"), indent=1)
    return v


def cmd_rescore(args):
    print(f"rescored {rescore_dir(args.runs_dir)} cases")
    print(oracle.table(oracle.aggregate(args.runs_dir)))
    return 0


def cmd_report(args):
    rows = oracle.aggregate(args.runs_dir)
    print(oracle.table(rows))
    if args.json:
        json.dump(rows, open(args.json, "w"), indent=1)
    return 0


def reusable(out, want):
    """A saved verdict in out stands for this run only when its meta.json records the same candidate: the cilock
    binary, the scenario binary, the capture mode, the variant and the column, and the case it ran: id, family, seed
    and range (a split read with --split-path can keep an id and change the rest). Anything else is a different run."""
    try:
        meta = json.load(open(os.path.join(out, "meta.json")))
    except (OSError, ValueError):
        return False
    return all(meta.get(k) == want.get(k) for k in REUSE_KEYS)


def pid_level():
    """This process's pid-namespace depth (NSpid levels - 1): the namespace cilock runs in when the harness starts
    it, and so the level of the trace's pids in every manifest process's NSpid."""
    try:
        for line in open("/proc/self/status"):
            if line.startswith("NSpid:"):
                return len(line.split()) - 2
    except OSError:
        pass
    return None


def child_failures(mpath):
    """How many scenario processes recorded a failed child (scen.c wait_all writes <manifest>-childfail): a child
    that died before writing its fragment leaves the manifest without its accesses. Only a missing marker means
    none: one that is there but empty, malformed or unreadable still says something failed."""
    marker = mpath + "-childfail"
    if not os.path.lexists(marker):
        return 0
    try:
        counts = [int(x) for x in open(marker).read().split()]
    except (OSError, ValueError):
        return 1
    return max(sum(counts), 1)


def ci_failures(results, rows, baseline):
    """Why the CI subset fails, or [] when it passes. Without a baseline any ERROR or FAIL verdict fails. With one,
    an ERROR still fails, and a family x column fails when its FAIL verdicts or any hard count exceed the
    baseline's (absent: zero). The FAIL count is what catches a case failed by lineage (wrong or silently missing
    parent) or a run expectation, which carry no hard access count."""
    if not results:
        return ["no case ran: an empty subset is not a pass"]
    out = [f"{r.get('case')}: ERROR {r.get('error', '')}" for r in results if r.get("verdict") == "ERROR"]
    if baseline is None:
        out += [f"{r.get('case')}: {r.get('verdict')} {r.get('counts', {})}" for r in results
                if r.get("verdict") not in ("PASS", "PASS_GAP", "ERROR")]
        return out
    base = {(b.get("family"), b.get("column")): b for b in baseline}
    for r in rows:
        b = base.get((r["family"], r["column"]), {})
        for k in ("FAIL",) + tuple(HARD_COUNTS):
            if r.get(k, 0) > b.get(k, 0):
                out.append(f"{r['family']} {r['column']}: {k} {r.get(k, 0)} above baseline {b.get(k, 0)}")
    return out


def run_split(split_name, cilock, out_root, families=None, variants=None, column=None, max_cases=None, capture="trace:ebpf",
              split_path=None, scen_bin=None, extra_families=(), rerun_errors=False, force_families=()):
    """Run every scenario case of a split. split_path overrides splits/<name>.json (the sealed split is never in the
    repo); scen_bin overrides the scenario binary (a build that carries extra families); extra_families are run in
    addition to CORE_FAMILIES."""
    split = json.load(open(split_path)) if split_path else load_split(split_name)
    rng = split.get("range", split_name)
    built = json.load(open(os.path.join(HERE, "scenarios", "bin", "built.json")))
    known = set(CORE_FAMILIES) | set(extra_families) | set(os.environ.get("TRACECHECK_EXTRA_FAMILIES", "").split(","))
    cilock_sha = sha256_file(cilock)
    results = []
    for c in split["cases"]:
        if families and c["family"] not in families:
            continue
        if c["family"] not in known:
            continue
        vs = (variants or LIBC_VARIANTS) if c["family"] == "libc-matrix" else (variants or ["glibc-dynamic"])
        for v in vs:
            if not built.get(v, {}).get("ok"):
                # a requested case that cannot run is a harness failure, never a silently smaller split
                r = {"case": c["id"], "family": c["family"], "column": column or os.uname().release, "variant": v,
                     "verdict": "ERROR", "counts": {}, "error": f"scenario variant {v} was not built"}
                print(f"{c['id']} {v}: ERROR {r['error']}", flush=True)
                results.append(r)
                if max_cases and len(results) >= max_cases:
                    return results
                continue
            if c["family"] == "clocks" and os.environ.get("TRACECHECK_IN_VM") != "1":
                print(f"{c['id']}: skipped (the clocks family steps CLOCK_REALTIME; host runs only inside a kernel VM)", flush=True)
                continue
            base = os.path.join(out_root, c["id"].replace("/", "-") + "-" + v)
            out, prev_dir = base, None
            k = 0
            sbin = scen_bin if (scen_bin and v == "glibc-dynamic") else os.path.join(HERE, "scenarios", "bin", v, "scen")
            want = {"case": c["id"], "family": c["family"], "seed": c["seed"], "range": rng, "cilock_sha256": cilock_sha, "scen_sha256": sha256_file(sbin) if os.path.exists(sbin) else None,
                    "capture": capture, "variant": v, "column": column or os.uname().release}
            while os.path.isdir(out) and os.listdir(out):
                if not os.path.exists(os.path.join(out, "verdict.json")):
                    k += 1  # an interrupted attempt: its artifacts stay as they are, the retry gets a fresh dir
                    out = f"{base}-r{k}"
                    continue
                prev = json.load(open(os.path.join(out, "verdict.json")))
                if prev.get("superseded"):
                    k += 1
                    out = f"{base}-r{k}"
                    continue
                if (rerun_errors and prev.get("verdict") == "ERROR") or c["family"] in (force_families or ()) \
                        or not reusable(out, want):  # a verdict for another binary, scenario or mode is not this run's
                    prev_dir, k = out, k + 1
                    out = f"{base}-r{k}"  # cilock never overwrites evidence: a re-run gets a fresh dir
                    continue
                results.append(reused_verdict(out))  # same run, scored by today's oracle
                break
            if max_cases and len(results) >= max_cases:  # reused verdicts count toward the subset like new ones
                return results
            else:
                pass
            if os.path.exists(os.path.join(out, "verdict.json")):
                continue
            if prev_dir:
                old = json.load(open(os.path.join(prev_dir, "verdict.json")))
                old["superseded"] = True
                json.dump(old, open(os.path.join(prev_dir, "verdict.json"), "w"), indent=1)
            r = run_case(c["id"], c["family"], c["seed"], cilock, out, variant=v, column=column, rng=rng, capture=capture,
                         scen_bin=(scen_bin if v == "glibc-dynamic" else None))
            r["family"] = c["family"] + ("" if c["family"] != "libc-matrix" else f"/{v}")
            json.dump(r, open(os.path.join(out, "verdict.json"), "w"), indent=1)
            results.append(r)
            print(f"{c['id']} {v}: {r['verdict']} {r.get('counts', {})} {r.get('error', '')}", flush=True)
            if max_cases and len(results) >= max_cases:
                return results
    return results


def cmd_split(args):
    run_split(args.split, args.cilock, args.out, families=args.family, variants=args.variant, column=args.column, max_cases=args.max_cases,
              capture=args.capture, split_path=args.split_path, scen_bin=args.scen_bin, rerun_errors=args.rerun_errors,
              force_families=args.force_family or ())
    print(oracle.table(oracle.aggregate(args.out)))
    return 0


CI_FAMILIES = ["open-family", "proc-shapes", "rw-identity", "paths"]


def ci_budget(families, max_cases):
    """The case cap per family: max_cases spread over every family (the first ones take the remainder), so no
    family is starved by the ones listed before it. At least one case each."""
    n = len(families)
    if not max_cases:
        return {f: None for f in families}
    return {f: max(1, max_cases // n + (1 if i < max_cases % n else 0)) for i, f in enumerate(families)}


def ci_coverage_failures(res, families):
    """A family the subset requires that produced no case is a failure: an empty subset is not a pass."""
    seen = {str(r.get("family", "")).split("/")[0] for r in res}
    return [f"{f}: no case ran" for f in families if f not in seen]


def cmd_ci(args):
    t0 = time.time()
    # glibc-dynamic for the shape/path families; the libc matrix on its two cheapest variants. ~4-5 min on a 64-core host.
    res = []
    for fam, cap in ci_budget(CI_FAMILIES, args.max_cases).items():
        res += run_split("dev", args.cilock, args.out, families=[fam], max_cases=cap)
    res += run_split("dev", args.cilock, args.out, families=["libc-matrix"], variants=["glibc-dynamic", "musl-static"], max_cases=12)
    rows = oracle.aggregate(args.out)
    print(oracle.table(rows))
    print(f"ci: {len(res)} cases in {time.time() - t0:.0f}s")
    fails = ci_coverage_failures(res, CI_FAMILIES + ["libc-matrix"])
    fails += ci_failures(res, rows, json.load(open(args.baseline)) if args.baseline else None)
    for f in fails:
        print("ci: FAIL", f)
    return 1 if fails else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--variants", nargs="*", default=list(VARIANTS))
    b.set_defaults(fn=cmd_build)
    r = sub.add_parser("run")
    r.add_argument("--split", default="dev")
    r.add_argument("--case")
    r.add_argument("--family")
    r.add_argument("--seed", type=int)
    r.add_argument("--cilock", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--variant", default="glibc-dynamic")
    r.add_argument("--layout", default="host")
    r.add_argument("--column")
    r.add_argument("--range", default="dev")
    r.add_argument("--condition", action="append")
    r.add_argument("--capture", default="trace:ebpf")
    r.add_argument("--keep-work", action="store_true")
    r.set_defaults(fn=cmd_run)
    s = sub.add_parser("score")
    s.add_argument("--manifest", required=True)
    s.add_argument("--trace")
    s.add_argument("--nonce")
    s.add_argument("--exit", type=int, default=0)
    s.set_defaults(fn=cmd_score)
    rs = sub.add_parser("rescore")
    rs.add_argument("runs_dir")
    rs.set_defaults(fn=cmd_rescore)
    rp = sub.add_parser("report")
    rp.add_argument("runs_dir")
    rp.add_argument("--json")
    rp.set_defaults(fn=cmd_report)
    sp = sub.add_parser("split")
    sp.add_argument("--split", default="dev")
    sp.add_argument("--cilock", required=True)
    sp.add_argument("--out", required=True)
    sp.add_argument("--family", action="append")
    sp.add_argument("--variant", action="append")
    sp.add_argument("--column")
    sp.add_argument("--capture", default="trace:ebpf")
    sp.add_argument("--max-cases", type=int)
    sp.add_argument("--split-path", help="a split JSON outside the repo (sealed)")
    sp.add_argument("--rerun-errors", action="store_true", help="re-run cases whose verdict is ERROR (harness problem)")
    sp.add_argument("--force-family", action="append", help="re-run every case of this family even if a verdict exists")
    sp.add_argument("--scen-bin", help="scenario binary to use for the glibc-dynamic variant (a build with extra families)")
    sp.set_defaults(fn=cmd_split)
    ci = sub.add_parser("ci")
    ci.add_argument("--cilock", required=True)
    ci.add_argument("--out", required=True)
    ci.add_argument("--baseline")
    ci.add_argument("--max-cases", type=int, default=24)
    ci.set_defaults(fn=cmd_ci)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
