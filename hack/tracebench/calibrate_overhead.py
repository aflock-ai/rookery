"""Calibrate cilock's self-reported trace overhead (summary.diagnostics.overhead) against the true overhead.

For each workload, every round runs the same input three ways in a shuffled order, through tracebench's own
run_once (same fresh input copies, work directory and run user):
  plain     the bare build
  untraced  `cilock run` without --trace: cilock's costs that do not depend on tracing (signing, attestors)
  traced    `cilock run --trace` with tracebench's fixed FLAGS
True overhead = traced wall - untraced wall. Captured fraction = median self-reported total / median true
overhead. tracebench.py itself is not changed; this only calls it.
docs/design/planned/trace-overhead-accounting.md.

Usage (on the benchmark host, as root, like tracebench):
  python3 calibrate_overhead.py --bin ~/bin/cilock-NAME --suite workloads/train [--rounds 7] [--only a,b]
      [--tracer ebpf|ptrace] [--out result.json]
"""
import argparse
import json
import pathlib
import random
import statistics
import sys

import tracebench as tb

TRACE_FLAGS = ("--trace", "--capture-mode", "trace", "trace:ebpf", "trace:ptrace")


def self_report(pred):
    """summary.diagnostics.overhead from a verified receipt payload, or None if the receipt has none."""
    for a in pred["predicate"]["attestations"]:
        if a["type"].rsplit("/", 2)[-2] == "command-run":
            return ((a["attestation"].get("summary") or {}).get("diagnostics") or {}).get("overhead")
    return None


def parts(rep):
    """The measured parts of a self-report: seconds of wall, and the opt-in BPF CPU seconds as "bpfCpu"."""
    out = {k: v.get("seconds") for k, v in (rep or {}).items()
           if isinstance(v, dict) and k not in ("total", "bpf") and v.get("status") == "measured"}
    b = (rep or {}).get("bpf") or {}
    if b.get("status") == "measured":
        out["bpfCpu"] = b.get("cpuSeconds")
    return out


def summarize(rounds):
    """rounds: [{"plain": s, "untraced": s, "traced": s, "reported": s or None, "parts": {...}}].
    The captured fraction compares medians, so one noisy round moves neither side much."""
    med = {m: statistics.median(r[m] for r in rounds) for m in ("plain", "untraced", "traced")}
    reported = [r["reported"] for r in rounds if r["reported"] is not None]
    true_over = med["traced"] - med["untraced"]
    out = {"wall_median": med, "true_overhead": true_over, "overhead_vs_plain": med["traced"] - med["plain"],
           "rounds": rounds, "reported_rounds": len(reported)}
    if reported:
        rep = statistics.median(reported)
        out["reported_median"] = rep
        out["captured_fraction"] = rep / true_over if true_over > 0 else None
        # The per-round true delta is noisy (two runs); its median says how far the medians can be trusted.
        out["true_overhead_round_median"] = statistics.median(r["traced"] - r["untraced"] for r in rounds)
    return out


def run_mode(suite, wl, mode, binary, label):
    """One run of a mode; for traced, the self-report from its receipt."""
    saved = tb.FLAGS
    if mode == "untraced":
        tb.FLAGS = [f for f in tb.FLAGS if f not in TRACE_FLAGS]
    try:
        wall, _, _ = tb.run_once(suite, wl, "plain" if mode == "plain" else "cand", binary, label)
    finally:
        tb.FLAGS = saved
    if mode != "traced":
        return wall, None
    receipt = tb.WORK / "receipts" / f"{wl.stem}-cand-{label}" / "r.json"
    return wall, self_report(tb._dsse(receipt))


def calibrate(suite, binary, n_rounds, only="", seed=None):
    rng = random.Random(seed)
    tb.setup(suite, only)
    report = {}
    for wl in tb.workloads(suite, only):
        for mode in ("plain", "untraced", "traced"):          # warm-up, as tracebench does
            run_mode(suite, wl, mode, binary, f"cal0-{mode}")
        rounds = []
        for n in range(1, n_rounds + 1):
            order = ["plain", "untraced", "traced"]
            rng.shuffle(order)
            row = {}
            for mode in order:
                wall, rep = run_mode(suite, wl, mode, binary, f"cal{n}-{mode}")
                row[mode] = wall
                if mode == "traced":
                    total = (rep or {}).get("total") or {}
                    row["reported"] = total.get("seconds") if total.get("status") == "measured" else None
                    row["parts"] = parts(rep)
            rounds.append(row)
        s = summarize(rounds)
        report[wl.stem] = s
        cf = s.get("captured_fraction")
        print(f"{wl.stem:12} plain {s['wall_median']['plain']:6.2f}s  untraced {s['wall_median']['untraced']:6.2f}s"
              f"  traced {s['wall_median']['traced']:6.2f}s  true {s['true_overhead']:+6.2f}s"
              f"  reported {s.get('reported_median', float('nan')):6.2f}s"
              f"  captured {cf if cf is not None else float('nan'):.2f}", flush=True)
    return report


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bin", required=True)
    ap.add_argument("--suite", required=True)
    ap.add_argument("--rounds", type=int, default=7)
    ap.add_argument("--only", default="")
    ap.add_argument("--seed", type=int, default=None)
    ap.add_argument("--tracer", choices=("ebpf", "ptrace"), default="ebpf")
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    tb.set_tracer(args.tracer)
    report = calibrate(pathlib.Path(args.suite).resolve(), pathlib.Path(args.bin).resolve(), args.rounds,
                       args.only, args.seed)
    if args.out:
        pathlib.Path(args.out).write_text(json.dumps({"tracer": args.tracer, "bin": args.bin, "workloads": report},
                                                     indent=2))
    sys.exit(0)


if __name__ == "__main__":
    main()
