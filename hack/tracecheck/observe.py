#!/usr/bin/env python3
"""Second observer for real builds (HARNESS-tbharn.md §4): the kernel audit subsystem beside cilock, strace as a
slow tie-breaker, compared on DISTINCT FILES, never event counts. Lives beside oracle.py (blind spots: observers/BLINDSPOTS.md).

This file is the reading side: it turns captured `ausearch --raw` records into a distinct-file witness and compares
that witness with a cilock trace. Capturing the records (installing audit rules, running the build, collecting)
is observe_run.py.

  observe.py parse  audit.raw [--root-pid N] [--skip-pid N ...]   ausearch --raw -> observer.json (distinct files)
  observe.py compare --observer observer.json --trace att.json [--detail]   distinct-file diff vs a cilock trace

Scoping: the traced tree is the pid tree reconstructed from the capture's fork/exec records (host ppid links) under
the root pid. Blind spots: observers/BLINDSPOTS.md. Docker containers share the host audit subsystem; records carry host pids.
"""
import argparse
import json
import os
import re
import sys

OPEN_SYSCALLS = "open,openat,openat2,creat,open_by_handle_at,execve,execveat"
# Process creation: a child that forks without opening or exec'ing anything is only linked into the tree by its
# parent's clone/fork record (the child pid is that record's exit value).
PROC_SYSCALLS = "clone,fork,vfork,clone3"
FORK_SYSCALLS = set(PROC_SYSCALLS.split(","))
# Syscalls whose a0 is a directory fd that a relative name is resolved against (AT_FDCWD = -100 means CWD).
DIRFD_SYSCALLS = {"openat", "openat2", "execveat", "open_by_handle_at"}
AT_FDCWD = 0xffffff9c
# Syscall numbers of OPEN_SYSCALLS per audit arch, for raw records that carry no SYSCALL=<name> enrichment.
SYSCALL_NAMES = {
    "c000003e": {2: "open", 257: "openat", 437: "openat2", 85: "creat", 304: "open_by_handle_at", 59: "execve",
                 322: "execveat", 56: "clone", 57: "fork", 58: "vfork", 435: "clone3"},     # x86_64
    "40000003": {5: "open", 295: "openat", 437: "openat2", 8: "creat", 342: "open_by_handle_at", 11: "execve",
                 358: "execveat", 120: "clone", 2: "fork", 190: "vfork", 435: "clone3"},   # i386
    "c00000b7": {56: "openat", 437: "openat2", 265: "open_by_handle_at", 221: "execve", 281: "execveat",
                 220: "clone", 435: "clone3"},                                         # aarch64
    "40000028": {5: "open", 322: "openat", 437: "openat2", 8: "creat", 371: "open_by_handle_at", 11: "execve",
                 387: "execveat", 120: "clone", 2: "fork", 190: "vfork", 435: "clone3"},   # arm (AArch64's b32 rule)
}
# The syscalls whose names distinct_files classifies. Any other name (a number no table above decodes) is unresolved.
KNOWN_OPEN_SYSCALLS = set(OPEN_SYSCALLS.split(","))


def syscall_name(raw, arch):
    """The syscall's name: the enriched name as is, or the number decoded by the record's arch. An unknown number
    stays numeric, and distinct_files reports its names as unresolved."""
    if raw is None or not raw.isdigit():
        return raw
    return SYSCALL_NAMES.get((arch or "").lower(), {}).get(int(raw), raw)
O_WRONLY, O_RDWR, O_ACCMODE = 0o1, 0o2, 0o3
# Flags that change what the access-mode bits mean (same value on x86_64, i386, aarch64 and arm): an O_PATH open
# grants no read or write whatever the mode bits say (the kernel ignores them), and an O_TMPFILE open names a
# directory and creates an unnamed file. Neither is a read or write of the path in the record.
O_PATH, O_TMPFILE_BIT = 0o10000000, 0o20000000
NOISE = (re.compile(r"^/proc/"), re.compile(r"^/sys/"), re.compile(r"^/dev/"), re.compile(r"^/run/"),
         re.compile(r"\(deleted\)$"), re.compile(r"^/tmp/go-build"), re.compile(r"/\.tmp[A-Za-z0-9]{6}$"))


def classify(path):
    for rx in NOISE:
        if rx.search(path):
            return "noise:" + rx.pattern
    return "file"


def audit_value(raw):
    """An audit string field: quoted is literal; unquoted all-hex is audit's encoding of a value holding a space,
    quote or control character (2F772F612062 is "/w/a b"); anything else (e.g. (null)) is as is."""
    if raw.startswith('"'):
        return raw.strip('"')
    if raw and len(raw) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", raw):
        return os.fsdecode(bytes.fromhex(raw))
    return raw


def parse_raw(text):
    """ausearch --raw / audit.log text -> list of events: {serial, syscall, success, pid, ppid, ses, flags, paths[]}.
    SYSCALL + CWD + PATH records of one event share `msg=audit(ts:serial)`."""
    events = {}
    for line in text.splitlines():
        m = re.search(r"msg=audit\(([\d.]+):(\d+)\)", line)
        if not m:
            continue
        # The record type is a field, not a line prefix: with name_format set, audit writes `node=<host> type=...`.
        t = re.search(r"(?:^|\s)type=(\w+)", line)
        rtype = t.group(1) if t else None
        serial = m.group(2)
        ev = events.setdefault(serial, {"serial": int(serial), "ts": float(m.group(1)), "paths": [], "cwd": None})
        if rtype == "SYSCALL":
            f = dict(re.findall(r"(\w+)=(\S+)", line))
            ev.update({"syscall": f.get("SYSCALL") or syscall_name(f.get("syscall"), f.get("arch")), "success": f.get("success") == "yes",
                       "pid": int(f.get("pid", -1)), "ppid": int(f.get("ppid", -1)), "ses": f.get("ses"),
                       "arch": f.get("arch"), "exit": f.get("exit"), "a0": f.get("a0"), "a1": f.get("a1"), "a2": f.get("a2"), "key": f.get("key", "").strip('"')})
        elif rtype == "CWD":
            m2 = re.search(r'cwd=("[^"]*"|\S+)', line)
            if m2:
                ev["cwd"] = audit_value(m2.group(1))
        elif rtype == "PATH":
            f = dict(re.findall(r'(\w+)=("[^"]*"|\S+)', line))
            name = audit_value(f.get("name", ""))
            # Only the exact unquoted sentinel is "no name"; a quoted "(null).h" is a real file.
            if f.get("name", "") == "(null)" or not name:
                continue
            ev["paths"].append({"name": name, "nametype": f.get("nametype", ""), "inode": f.get("inode"), "dev": f.get("dev")})
    return [e for e in events.values() if e.get("syscall")]


# The argument index of the open flags, per open-family syscall whose flags are a plain register. A known open
# syscall absent here (openat2: flags live in a user-space struct the audit record does not carry) has an access mode
# nothing in the record states.
FLAGS_ARG = {"open": "a1", "openat": "a2", "open_by_handle_at": "a2"}


def open_flags(ev):
    """The open flags argument, or None when the record does not state them (openat2's struct, a missing or
    unparsable register): the caller reports the name as unresolved rather than as a read."""
    sc = ev.get("syscall")
    if sc == "creat":
        return O_WRONLY | 0o100 | 0o1000
    arg = FLAGS_ARG.get(sc)
    if arg is None or not ev.get(arg):
        return None
    try:
        return int(ev[arg], 16)
    except ValueError:
        return None


def fork_child(ev):
    """The child pid of a successful clone/fork/vfork/clone3 record, else None."""
    if ev.get("syscall") not in FORK_SYSCALLS or not ev.get("success"):
        return None
    try:
        child = int(ev.get("exit") or "")
    except ValueError:
        return None
    return child if child > 0 else None


def relative_to_dirfd(ev):
    """True when the event's relative names resolve against a directory fd rather than CWD."""
    if ev.get("syscall") not in DIRFD_SYSCALLS:
        return False
    try:
        return int(ev.get("a0") or "", 16) & 0xffffffff != AT_FDCWD
    except ValueError:
        return True


def ambiguous_pids(events):
    """Pids that appear under more than one parent in the capture. A pid is reused once its process exits, and the
    capture records no exits, so a pid with two different parents is two processes (or one reparented) that numbers
    alone cannot tell apart: it is never confirmed as the build's."""
    parents = {}
    for ev in events:
        parents.setdefault(ev["pid"], set()).add(ev["ppid"])
    return {p for p, pp in parents.items() if len(pp) > 1}


def ppid_closure(events, seed, exclude=frozenset()):
    """seed grown by host ppid links: every pid whose record names a member as its parent. pids in exclude never
    join (they are seeds only if the caller put them there)."""
    tree = set(seed)
    changed = True
    while changed:
        changed = False
        for ev in events:
            if ev["ppid"] in tree and ev["pid"] not in tree and ev["pid"] not in exclude:
                tree.add(ev["pid"])
                changed = True
    return tree


def distinct_files(events, root_pid=None, ses=None, skip_pids=()):
    """Distinct files opened successfully: {"reads": {path: {...}}, "writes": {...}, "execs": {...}, "pids": N}.
    Scope: the pid tree under root_pid and/or the audit session. The tree is grown from host ppid links only. A
    clone/fork return value is the child's id in the forker's pid namespace, not a host pid, so a pid reached only
    that way (and its ppid descendants) is listed under "unconfirmed_pids" and its names are reported as unresolved:
    it may be a reparented build child or an unrelated host process whose pid collides with a namespace-local id.
    skip_pids: processes kept in the tree for ancestry but whose own events are not the build's (strace's, when it
    runs the build): their opens and execs are the tool's, not the build's."""
    amb = ambiguous_pids(events) if root_pid else set()
    # A root seen under two parents is two processes: nothing under it is confirmed, everything it and its
    # descendants opened is unresolved, and the caller refuses the capture ("root_ambiguous").
    root_ambiguous = root_pid in amb
    tree = ppid_closure(events, {root_pid}, exclude=amb) if root_pid and not root_ambiguous else set()
    unconfirmed = set()
    while root_pid:
        members = tree | unconfirmed
        reached = {c for ev in events if ev["pid"] in members and (c := fork_child(ev))}
        grown = ppid_closure(events, reached | unconfirmed, exclude=amb) - tree
        if grown == unconfirmed:
            break
        unconfirmed = grown
    out = {"reads": {}, "writes": {}, "execs": {}, "pids": sorted(tree), "unconfirmed_pids": sorted(unconfirmed),
           "events": 0, "unsuccessful": 0, "unresolved": set(), "root_ambiguous": root_ambiguous}
    members = tree | unconfirmed
    # A reused pid whose records name a member as parent may be the build's or an unrelated process's: its names
    # (and its descendants') are unresolved, never confirmed.
    reused = {p for p in amb if any(e["pid"] == p and e["ppid"] in members for e in events)} | ({root_pid} if root_ambiguous else set())
    shadow = ppid_closure(events, reused) if reused else set()
    for ev in events:
        if root_pid and ev["pid"] not in members and ev["pid"] not in shadow:
            continue
        if ev["pid"] in skip_pids:
            continue
        if ses and ev.get("ses") != ses:
            continue
        out["events"] += 1
        if not ev.get("success"):
            out["unsuccessful"] += 1
            continue
        known = ev["syscall"] in KNOWN_OPEN_SYSCALLS
        for p in ev["paths"]:
            if p["nametype"] not in ("NORMAL", "CREATE", "") or p["name"].endswith("/"):
                continue
            path = p["name"]
            if not known or ev["pid"] in unconfirmed or ev["pid"] in shadow:   # access mode or ownership unknown: report, do not guess
                out["unresolved"].add(path)
                continue
            if not path.startswith("/"):
                # under a directory fd, or with no CWD record, the directory is not in the record: do not guess
                if relative_to_dirfd(ev) or not ev.get("cwd"):
                    out["unresolved"].add(path)
                    continue
                path = os.path.join(ev["cwd"], path)
            path = os.path.normpath(path)
            bucket = "execs" if ev["syscall"] in ("execve", "execveat") else None
            if bucket is None:
                fl = open_flags(ev)
                if fl is None:   # the record does not state the access mode: report, do not guess
                    out["unresolved"].add(path)
                    continue
                # The mode bits do not describe the access: O_PATH and O_TMPFILE void them, and mode 3 (neither read
                # nor write) is a descriptor that permits neither. Report, do not guess.
                if fl & (O_PATH | O_TMPFILE_BIT) or fl & O_ACCMODE == O_ACCMODE:
                    out["unresolved"].add(path)
                    continue
                acc = fl & O_ACCMODE
                # Read and write eligibility come from the access mode alone; creating or truncating adds a write
                # without taking the read away (an O_RDONLY|O_CREAT descriptor is still readable).
                reads = acc in (0, O_RDWR)
                writes = acc in (O_WRONLY, O_RDWR) or p["nametype"] == "CREATE" or bool(fl & 0o1000)
                for flag, bucket_name in ((reads, "reads"), (writes, "writes")):
                    if flag:
                        out[bucket_name].setdefault(path, {"inode": p["inode"], "dev": p["dev"], "pids": set()})["pids"].add(ev["pid"])
                continue
            out[bucket].setdefault(path, {"inode": p["inode"], "dev": p["dev"], "pids": set()})["pids"].add(ev["pid"])
    for b in ("reads", "writes", "execs"):
        for v in out[b].values():
            v["pids"] = sorted(v["pids"])
    out["unresolved"] = sorted(out["unresolved"])
    return out


def trace_files(att_path):
    """Distinct files in a cilock trace: reads (openedFiles + unhashedOpens), writes (fileOps + product inventory),
    plus the files-dimension gap kinds and counts. Uses oracle.py next to this file."""
    import oracle  # beside this file
    pred = oracle.decode(json.load(open(att_path)))
    idx = oracle.add_inventories(oracle.index_trace(pred), oracle.load_inventories(att_path))
    dims = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "dims.json")))
    gaps = [(g.get("kind"), g.get("count")) for g in idx["gaps"] if "files" in dims.get(g.get("kind"), []) or
            g.get("kind") in set(((idx["dimensions"] or {}).get("files") or {}).get("gaps") or [])]
    return {"reads": set(idx["reads"]) | set(idx["inv_reads"]), "writes": set(idx["writes"]) | set(idx["inv_writes"]),
            "files_gaps": gaps, "files_complete": oracle.dim_complete(idx, "files")}


USRMERGE = ("/lib/", "/lib64/", "/lib32/", "/bin/", "/sbin/")


def norm(path):
    """Fold the usrmerge aliases: a ptrace/audit observer records the name the caller used (/lib/x), the eBPF trace
    records the kernel-canonical path (/usr/lib/x). Both sides are folded onto /usr/... before comparing."""
    path = os.path.normpath(path)
    for pre in USRMERGE:
        if path.startswith(pre):
            return "/usr" + path
    return path


def compare(observer, trace, detail=False):
    """Distinct-file comparison. A read in the observer and not in the trace is a SILENT_LOSS_CANDIDATE when the
    trace's files dimension declares no gap; otherwise GAP_COVERED. Writes are compared separately (ptrace/audit
    count write-opens as opens; the trace lists them as writes/products)."""
    # An exec reads the executable (and its interpreter): an observer-only exec path is a missing file too.
    obs_reads = {norm(p) for p in observer["reads"]} | {norm(p) for p in observer.get("execs") or {}}
    obs_writes = {norm(p) for p in observer["writes"]}
    tr_reads, tr_writes = {norm(p) for p in trace["reads"]}, {norm(p) for p in trace["writes"]}
    rep = {"observer_reads": len(obs_reads), "trace_reads": len(tr_reads), "both_reads": len(obs_reads & tr_reads),
           "observer_only_reads": {}, "trace_only_reads": len(tr_reads - obs_reads),
           "observer_writes": len(obs_writes), "trace_writes": len(tr_writes), "both_writes": len(obs_writes & tr_writes),
           "observer_only_writes": {}, "files_gaps": trace["files_gaps"], "files_complete": trace["files_complete"],
           "silent_loss_candidates": 0, "gap_covered": 0, "audit_lost": observer.get("audit_lost"),
           "observer_unresolved": len(observer.get("unresolved") or [])}
    covered = bool(trace["files_gaps"])
    for p in sorted(obs_reads - tr_reads - tr_writes):
        c = classify(p)
        rep["observer_only_reads"][c] = rep["observer_only_reads"].get(c, 0) + 1
        if c == "file":
            if covered:
                rep["gap_covered"] += 1
            else:
                rep["silent_loss_candidates"] += 1
    for p in sorted(obs_writes - tr_writes - tr_reads):
        c = classify(p)
        rep["observer_only_writes"][c] = rep["observer_only_writes"].get(c, 0) + 1
    capacity, unbounded = 0, False
    for kind, count in trace["files_gaps"]:
        if count is None:
            unbounded = True
        else:
            capacity += int(count)
    rep["undercount"] = 0 if unbounded else max(0, rep["gap_covered"] - capacity)  # a counted gap covers at most its count
    if detail:
        rep["detail_observer_only_reads"] = sorted(p for p in obs_reads - tr_reads - tr_writes if classify(p) == "file")[:500]
    rep["false_complete_candidates"] = rep["silent_loss_candidates"] if trace["files_complete"] else 0
    return rep


def compare_traces(a_path, b_path, detail=False):
    """Distinct-file comparison of two cilock traces of the same build (e.g. eBPF vs the ptrace tie-breaker).
    Side B is the observer; side A is the trace under test. ptrace counts write-opens as opens (design §9), so a
    B-only read that A lists as a write is not a loss."""
    a, b = trace_files(a_path), trace_files(b_path)
    obs = {"reads": {p: {} for p in b["reads"]}, "writes": {p: {} for p in b["writes"]}, "audit_lost": None}
    rep = compare(obs, a, detail=detail)
    rep["b_files_gaps"] = b["files_gaps"]
    return rep


def cmd_compare_traces(args):
    print(json.dumps(compare_traces(args.a, args.b, detail=args.detail), indent=1))
    return 0


def cmd_parse(args):
    events = parse_raw(open(args.raw).read())
    files = distinct_files(events, root_pid=args.root_pid, skip_pids=args.skip_pid)
    # Records that all lie outside the root's tree are no witness of it: an unrecognized record format or rules that
    # matched other processes would otherwise publish "this build opened nothing".
    if files["root_ambiguous"]:
        print(f"observe: pid {args.root_pid} appears under more than one parent in the capture; it was reused, so "
              "no witness of the build's tree can be told from another process's; not writing a witness", file=sys.stderr)
        return 2
    if args.root_pid is not None and files["events"] == 0:
        print(f"observe: no audit record of the build's own process tree (pid {args.root_pid}) among {len(events)} parsed "
              "events; not writing a witness", file=sys.stderr)
        return 2
    print(json.dumps(files, indent=1))
    return 0


def cmd_compare(args):
    rep = compare(json.load(open(args.observer)), trace_files(args.trace), detail=args.detail)
    print(json.dumps(rep, indent=1))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("parse")
    p.add_argument("raw")
    p.add_argument("--root-pid", type=int)
    p.add_argument("--skip-pid", type=int, action="append", default=[],
                   help="a process kept in the tree for ancestry whose own events are not the build's (strace)")
    p.set_defaults(fn=cmd_parse)
    ct = sub.add_parser("compare-traces")
    ct.add_argument("--a", required=True, help="trace under test (eBPF)")
    ct.add_argument("--b", required=True, help="observer trace (ptrace)")
    ct.add_argument("--detail", action="store_true")
    ct.set_defaults(fn=cmd_compare_traces)
    c = sub.add_parser("compare")
    c.add_argument("--observer", required=True)
    c.add_argument("--trace", required=True)
    c.add_argument("--detail", action="store_true")
    c.set_defaults(fn=cmd_compare)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
