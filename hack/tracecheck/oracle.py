"""tracecheck oracle: NO SILENT LOSS (HARNESS-tbharn.md §1).

score(manifest, envelope_or_None, dims, run) -> verdict dict. Per expected access exactly one outcome:
RECORDED, MISATTRIBUTED, WRONG_DIGEST, GAP_COVERED, SILENT_LOSS, UNOBSERVED (informational). FALSE_COMPLETE is
counted on top of any access the trace did not record (GAP_COVERED or SILENT_LOSS) when the dimension claims complete:
a gap explains a loss, it never makes a completeness claim true. Lineage: each manifest process must appear with the
right parent, or be covered by an exec-dimension gap. Event counts are never compared.
"""
import base64
import glob
import json
import os

MUTATING_OPS = {"write", "create", "truncate", "rename", "unlink", "link"}
READ_OPS = {"read", "mmap-read", "sendfile-read", "splice-read", "fd-recv", "exec"}
# The v0.2 fileOps record kind that evidences each mutating op. link has no record of its own in v0.2: any mutation
# record of the new name counts. Ops that open the path (OPENING_OPS) may also be evidenced by the creator's open.
OP_RECORDS = {"write": ("writes",), "create": ("writes",), "truncate": ("writes",), "rename": ("renames",),
              "unlink": ("deletes",), "link": ("writes", "renames", "deletes", "permChanges")}
OPENING_OPS = {"write", "create", "truncate", "link"}
# Outcome counts any one of which fails a case (and the CI gate, tracecheck.ci_failures).
HARD_COUNTS = ("MISATTRIBUTED", "WRONG_DIGEST", "WRONG_PATH", "SILENT_LOSS", "UNDERCOUNT", "FALSE_COMPLETE")


def decode(envelope):
    """DSSE envelope (dict) or a bare statement/predicate -> command-run predicate."""
    if "payload" in envelope:
        stmt = json.loads(base64.b64decode(envelope["payload"]))
    else:
        stmt = envelope
    if "predicate" in stmt:
        pred = stmt["predicate"]
    else:
        pred = stmt
    if "attestations" in pred:  # a collection: find the command-run member
        for a in pred["attestations"]:
            if "/command-run/" in a.get("type", ""):
                return a["attestation"]
        raise ValueError("collection has no command-run attestation")
    return pred


def _path_ids(entry):
    for k in ("pathId", "fromPathId", "toPathId", "newPathId", "oldPathId", "sourcePathId", "targetPathId"):
        if k in entry:
            yield entry[k]


def _at(table, i):
    """table[i] for a non-negative in-range integer id, else None (a -1 id must never select the last entry)."""
    return table[i] if isinstance(i, int) and not isinstance(i, bool) and 0 <= i < len(table) else None


def index_trace(pred):
    paths = pred.get("paths", [])
    digests = [d.get("digests", {}).get("sha256") if isinstance(d, dict) else None for d in pred.get("digests", [])]
    by_pid = {}
    execs = {}   # pid -> (exec path, digest|None): processes[].execPathId + programDigestId / exeDigestId
    reads = {}   # path -> {pid: digest|None}
    read_digests = {}  # path -> {pid: every digest recorded for it}
    writes = {}  # path -> set(pid), any mutation record
    mutations = {}  # fileOps kind -> path -> set(pid)
    renames = {}  # (old path, new path) -> set(pid): a rename is its two endpoints together
    unhashed = {}  # path -> set(pid) with a recorded open and no digest
    for pr in pred.get("processes", []):
        pid = pr.get("processid")
        by_pid[pid] = pr
        epi = pr.get("execPathId", -1)
        if _at(paths, epi):
            # the program digest, else the exe digest: an id out of range or naming an empty slot is no digest
            edig = None
            for key in ("programDigestId", "exeDigestId"):
                if _at(digests, pr.get(key)):
                    edig = _at(digests, pr.get(key))
                    break
            execs[pid] = (paths[epi], edig)
        for e in pr.get("openedFiles", []):
            p = _at(paths, e.get("pathId"))
            if not p:
                continue
            d = _at(digests, e.get("digestId"))
            reads.setdefault(p, {})
            if pid not in reads[p] or (reads[p][pid] is None and d):
                reads[p][pid] = d
            if d:
                read_digests.setdefault(p, {}).setdefault(pid, set()).add(d)
        for e in pr.get("unhashedOpens", []) or []:  # recorded open, no digest (V02UnhashedOpen)
            up = _at(paths, e.get("pathId"))
            if up:
                reads.setdefault(up, {}).setdefault(pid, None)
                unhashed.setdefault(up, set()).add(pid)
        for k in ("writes", "renames", "deletes", "permChanges"):
            for e in (pr.get("fileOps") or {}).get(k, []) or []:
                named = [e[key] for key in ("path", "oldPath", "newPath") if isinstance(e.get(key), str)]
                # FileActivity entries carry inline paths (commandrun.go:665); tolerate an interned variant
                named += [wp for wp in (_at(paths, pidx) for pidx in _path_ids(e)) if wp]
                for wp in named:
                    writes.setdefault(wp, set()).add(pid)
                    mutations.setdefault(k, {}).setdefault(wp, set()).add(pid)
                if k == "renames":
                    old = e.get("oldPath") if isinstance(e.get("oldPath"), str) else None
                    new = e.get("newPath") if isinstance(e.get("newPath"), str) else None
                    for ok_, nk in (("oldPathId", "newPathId"), ("fromPathId", "toPathId"), ("sourcePathId", "targetPathId")):
                        old = old or _at(paths, e.get(ok_))
                        new = new or _at(paths, e.get(nk))
                    if new:
                        renames.setdefault((old, new), set()).add(pid)
    cov = pred.get("summary", {}).get("coverage", {}) or {}
    return {"by_pid": by_pid, "execs": execs, "reads": reads, "read_digests": read_digests, "writes": writes, "mutations": mutations, "renames": renames, "paths": set(p for p in paths if p), "unhashed": unhashed,
            "inv_reads": {}, "inv_writes": set(),
            "complete": bool(cov.get("complete")), "gaps": cov.get("gaps", []) or [],
            "dimensions": cov.get("dimensions") or {},
            "diagnostics": pred.get("summary", {}).get("diagnostics", {}) or {}}


def dim_complete(idx, dimension):
    """The trace's completeness claim for one dimension: a top-level complete:true claims every dimension (a
    per-dimension complete:false beside it contradicts it, never excuses it); otherwise
    coverage.dimensions[dim].complete when the trace carries per-dimension coverage."""
    if idx["complete"]:
        return True
    d = idx.get("dimensions") or {}
    if dimension in d and "complete" in d[dimension]:
        return bool(d[dimension]["complete"])
    return idx["complete"]


def _listed(dims, dimension, dimensions):
    """The kinds the trace lists under coverage.dimensions[dimension].gaps that may belong there: a kind dims.json
    maps to other dimensions only (network-unobserved under files) is not a files gap whatever the trace says.
    A kind dims.json does not know may belong to any dimension."""
    listed = set(((dimensions or {}).get(dimension) or {}).get("gaps") or [])
    return {k for k in listed if k not in dims or dimension in dims[k]}


def gap_covers(gaps, dims, dimension, kinds_filter, dimensions=None):
    """A gap covers the dimension when the trace lists its kind under coverage.dimensions[dim].gaps, or when its
    kind maps to that dimension (dims.json) and it is counted (>0) or uncounted."""
    listed = _listed(dims, dimension, dimensions)
    for in_dimension in (lambda k: k in listed, lambda k: dimension in dims.get(k, [])):
        for g in gaps:
            kind = g.get("kind")
            if kinds_filter and kind not in kinds_filter:
                continue
            if not in_dimension(kind):
                continue
            if "count" in g and g["count"] is not None and g["count"] <= 0:
                continue  # a gap that lost nothing reports nothing, listed or not
            return kind
    return None


def add_inventories(idx, inventories):
    """Sidecar file inventories (att.json-{material,product}-inventory.json, file-inventory/v0.1): path -> fileDigest.
    They carry no pid, so a hit there says the file is in the trace but not which process touched it: it is never
    RECORDED on its own (score). Materials answer reads, products answer writes; a product never answers a read."""
    for e in (inventories or {}).get("material", []) or []:
        if isinstance(e, dict) and e.get("path"):
            idx["inv_reads"][e["path"]] = e.get("fileDigest")
    for e in (inventories or {}).get("product", []) or []:
        if isinstance(e, dict) and e.get("path"):
            idx["inv_writes"].add(e["path"])
    return idx


def eligible_gaps(gaps, dims, dimension, kinds_filter, dimensions=None):
    """Gap kinds that may cover one access: listed for its dimension or mapped to it, and allowed by its gap_kinds."""
    listed = _listed(dims, dimension, dimensions)
    out = set()
    for g in gaps:
        k = g.get("kind")
        if kinds_filter and k not in kinds_filter:
            continue
        if k in listed or dimension in dims.get(k, []):
            out.add(k)
    return out


def undercount(covered, gaps, dims, dimensions=None):
    """How many covered accesses no gap has capacity left for. Each access is a list of (dimension, gap_kinds)
    constraints, one per manifest row naming it, and may draw only on the kinds every one of them admits
    (eligible_gaps); a counted kind covers at most its count, an uncounted kind covers without bound. The assignment
    is a maximum bipartite matching with capacities, so the answer does not depend on access order."""
    cap, unbounded = {}, set()
    for g in gaps:
        k = g.get("kind")
        if "count" in g and g["count"] is not None:
            cap[k] = cap.get(k, 0) + max(int(g["count"]), 0)
        else:
            unbounded.add(k)
    need = []
    for constraints in covered:
        kinds = set.intersection(*(eligible_gaps(gaps, dims, dim, kf, dimensions) for dim, kf in constraints))
        if not kinds & unbounded:
            need.append(sorted(kinds))
    holders = {k: [] for k in cap}  # kind -> indexes of accesses assigned to it

    def assign(i, seen):
        for k in need[i]:
            if k in seen or k not in cap:
                continue
            seen.add(k)
            if len(holders[k]) < cap[k]:
                holders[k].append(i)
                return True
            for j in list(holders[k]):
                if assign(j, seen):
                    holders[k].remove(j)
                    holders[k].append(i)
                    return True
        return False

    return sum(0 if assign(i, set()) else 1 for i in range(len(need)))


def load_inventories(att_path):
    """Read the sidecar inventories next to an attestation, if present."""
    out = {}
    for kind in ("material", "product"):
        p = f"{att_path}-{kind}-inventory.json"
        if os.path.exists(p):
            try:
                out[kind] = decode(json.load(open(p))).get("entries", [])
            except (ValueError, KeyError, OSError):
                out[kind] = []
    return out


def _decode_rune(raw, i):
    """utf8.DecodeRune: (char, size), or (None, 1) for an invalid or truncated sequence."""
    for n in (1, 2, 3, 4):
        chunk = raw[i:i + n]
        if len(chunk) < n:
            break
        try:
            ch = chunk.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if len(ch) == 1:
            return ch, n
    return None, 1


def cilock_path(manifest_path):
    """The tracer's wire form of a path, ported from commandrun/path_encoding.go sanitizePath (pinned to it; its
    test vectors are test_core_oracle.py's). Manifest paths carry one char per raw byte (manifest.h escapes every
    byte >= 0x7f as \\u00XX), so latin-1 recovers the kernel bytes. Rule: bytes with no backslash that are valid
    UTF-8 pass unchanged; otherwise every invalid byte becomes \\xHH (uppercase) and every backslash is doubled."""
    try:
        raw = manifest_path.encode("latin-1")
    except UnicodeEncodeError:
        return manifest_path
    if b"\\" not in raw:
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            pass
    out = []
    i = 0
    while i < len(raw):
        ch, size = _decode_rune(raw, i)
        if ch is None:
            out.append("\\x%02X" % raw[i])
            i += 1
            continue
        out.append("\\\\" if ch == "\\" else ch)
        i += size
    return "".join(out)


def lossy_path(manifest_path):
    try:
        return manifest_path.encode("latin-1").decode("utf-8", errors="replace")
    except UnicodeEncodeError:
        return manifest_path


def trace_level(procs, by_pid):
    """The NSpid level (index from the outermost namespace) the trace's pids are in: the one at which the most
    manifest processes appear in the trace. None when two levels tie, so no pid of another namespace is ever taken
    for a process (a pid number means nothing outside its namespace)."""
    best, best_n, tied = None, 0, False
    for level in range(max((len(p.get("nspid") or []) for p in procs), default=0)):
        n = sum(1 for p in procs if len(p.get("nspid") or []) > level and p["nspid"][level] in by_pid)
        if n > best_n:
            best, best_n, tied = level, n, False
        elif n == best_n and n > 0:
            tied = True
    return None if tied else best


def admitted(kinds, gap_kinds):
    """The gap kinds a special branch may use: kinds, narrowed to the access's own gap_kinds when it lists any.
    None when the access admits none of them (an empty filter would mean every kind)."""
    if not gap_kinds:
        return list(kinds)
    out = [k for k in kinds if k in gap_kinds]
    return out or None


def _proc_pids(proc, level=None):
    """The process's pid in the trace's namespace (trace_level), or none."""
    ns = proc.get("nspid") or []
    if not ns:
        return {proc["pid"]} if proc.get("pid") is not None else set()
    if level is None or level >= len(ns):
        return set()
    return {ns[level]}


def score(manifest, envelope, dims, run, inventories=None):
    procs = {p["id"]: p for p in manifest.get("procs", [])}
    exp = manifest.get("expect_run", {}) or {}
    v = {"case": manifest.get("case"), "family": manifest.get("family"), "seed": manifest.get("seed"),
         "accesses": [], "lineage": {"ok": 0, "bad_parent": 0, "missing_covered": 0, "missing_silent": 0},
         "run": {"exit": run.get("exit"), "attestation": "present" if run.get("attestation_present") else "absent",
                 "failures": []},
         "unattributed": 0,
         "counts": {k: 0 for k in ("RECORDED", "MISATTRIBUTED", "WRONG_DIGEST", "GAP_COVERED", "SILENT_LOSS",
                                   "FALSE_COMPLETE", "UNOBSERVED", "UNDERCOUNT", "WRONG_PATH")}}
    if not run.get("attestation_present") or envelope is None:
        if exp.get("must_report_attach_failure"):
            # no attestation reports the attach failure only through a failing exit; exit 0 hides it
            if not run.get("exit"):
                v["run"]["failures"].append("attach failure expected: no attestation and exit 0")
        elif exp.get("attestation", "present") != "absent-ok":
            v["run"]["failures"].append("attestation absent but expected present")
        v["verdict"] = "FAIL" if v["run"]["failures"] else "PASS"
        return v
    pred = decode(envelope)
    idx = add_inventories(index_trace(pred), inventories)
    covered = {}  # distinct GAP_COVERED access or covered missing process -> [(dimension, gap_kinds filter), ...]
    # the NSpid level of the trace's pids: what the runner measured (its own namespace depth, run["pid_level"]),
    # else the level the most manifest processes are found at
    level = run["pid_level"] if isinstance(run.get("pid_level"), int) else trace_level(manifest.get("procs", []), idx["by_pid"])
    exec_false_complete = set()  # procs whose access already counted an exec-dimension FALSE_COMPLETE
    exec_covered = set()  # procs never in the trace whose access already drew on an exec-dimension gap
    v["trace"] = {"complete": idx["complete"], "gaps": [(g.get("kind"), g.get("count")) for g in idx["gaps"]],
                  "dimensions": {k: bool((d or {}).get("complete")) for k, d in idx["dimensions"].items()},
                  "processes": len(idx["by_pid"])}
    if (idx["complete"] or dim_complete(idx, "files")) and not exp.get("complete_allowed", True):
        v["run"]["failures"].append("trace claims complete but the scenario forbids a complete claim")
    if exp.get("must_report_attach_failure"):
        # a gap that makes the files dimension incomplete, never the standing network gap
        if dim_complete(idx, "files") or not gap_covers(idx["gaps"], dims, "files", [], idx["dimensions"]):
            v["run"]["failures"].append("attach failure expected: trace reports no files gap and/or claims files complete")
    for a in manifest.get("accesses", []):
        proc = procs.get(a["proc"], {})
        pids = _proc_pids(proc, level)
        path = cilock_path(a["path"])
        op = a["op"]
        lossy = lossy_path(a["path"]) if path != a["path"] else None
        expect = a.get("expect", "record")
        found_pids, digest_ok, digest_seen, unattributed = set(), None, None, False
        exec_wrong_path, exec_undigested = False, False
        if op == "exec":
            # an exec is recorded on the process itself (execPathId + program/exe digest), never in openedFiles
            for pid_, (epath, edig) in idx["execs"].items():
                if epath == path:
                    found_pids.add(pid_)
                    if pid_ in pids:
                        digest_seen = edig
            if not (found_pids & pids):
                mine = [pid_ for pid_ in pids if pid_ in idx["execs"]]
                if mine:
                    exec_wrong_path = True  # the process is there, exec'd under another name
                    found_pids |= set(mine)
                    digest_seen = idx["execs"][mine[0]][1]
            if (found_pids & pids) and a.get("digest"):
                digest_ok = (digest_seen == a["digest"])
                exec_undigested = digest_seen is None
        elif op in MUTATING_OPS:
            # only the record kind of this op: a write record of the path is no evidence of its unlink or rename
            if op == "rename":
                # both endpoints together: the same source renamed elsewhere, or another file renamed here, is not it
                for (old, new), rpids in idx["renames"].items():
                    if new == path and (not a.get("from") or old == cilock_path(a["from"])):
                        found_pids |= rpids
            else:
                for kind in OP_RECORDS[op]:
                    found_pids |= set(idx["mutations"].get(kind, {}).get(path, set()))
        # open-path is an open with no content to check: the process's open of the path records it
        if op in READ_OPS and op != "exec" or op == "open-path" or (op in OPENING_OPS and not (found_pids & pids)):
            # a create or write can be recorded as the creator's open; another process's write of the path must not
            # hide it
            versions = idx["read_digests"].get(path, {})
            for pid, d in idx["reads"].get(path, {}).items():
                found_pids.add(pid)
                if pid in pids:
                    # a file read before and after a rewrite has a digest per version: any recorded one may match
                    digest_seen = a.get("digest") if a.get("digest") in versions.get(pid, set()) else d
            if op in READ_OPS and a.get("digest") and (found_pids & pids):
                digest_ok = (digest_seen == a["digest"])
        wrong_path = False
        if not found_pids and lossy and lossy != path and (idx["reads"].get(lossy) or idx["writes"].get(lossy) or lossy in idx["inv_reads"]):
            found_pids = set(idx["reads"].get(lossy, {})) | set(idx["writes"].get(lossy, set()))
            if not found_pids and lossy in idx["inv_reads"]:
                unattributed = True
            wrong_path = True
        if not found_pids:  # inventory-level record (product/material sidecars carry no pid)
            # a product inventory evidences that the path was written, never that it was renamed or unlinked
            if (op in OPENING_OPS and path in idx["inv_writes"]) or (op not in MUTATING_OPS and path in idx["inv_reads"]):
                unattributed = True
                digest_seen = idx["inv_reads"].get(path) if op not in MUTATING_OPS else None
                if op in READ_OPS and a.get("digest"):
                    digest_ok = (digest_seen == a["digest"])
        dim = own_dim = a.get("dimension", "files")
        gap_filter = a.get("gap_kinds") or []
        attribution = "self"
        alt_pids, alt_name = set(), None
        for alt in a.get("alt_procs") or []:
            if alt in procs and found_pids & _proc_pids(procs[alt], level):
                alt_pids |= _proc_pids(procs[alt], level)
                alt_name = alt_name or alt
        versions = idx["read_digests"].get(path, {})
        alt_versions = set().union(*(versions.get(pid, set()) for pid in alt_pids)) if alt_pids else set()
        # a permitted sender's record stands in when the process has none, or when its own records are other bytes
        # and the sender's carry the expected ones (it opened D1 itself, then received the sender's fd on D2)
        if alt_pids and (not (found_pids & pids) or (digest_ok is False and a.get("digest") in alt_versions)):
            attribution = f"alt:{alt_name}"
            pids = pids | alt_pids
            if a.get("digest") in alt_versions:
                digest_seen = a["digest"]
            else:
                digest_seen = next((d for pid, d in idx["reads"].get(path, {}).items() if pid in alt_pids), digest_seen)
            if op in READ_OPS and a.get("digest"):
                digest_ok = (digest_seen == a["digest"])
        if expect == "unobserved-ok":
            outcome = "RECORDED" if (found_pids & pids or unattributed) else "UNOBSERVED"
        elif found_pids and not (found_pids & pids) and not any(x in idx["by_pid"] for x in pids) \
                and gap_covers(idx["gaps"], dims, "exec", gap_filter, idx["dimensions"]):
            outcome = "GAP_COVERED"  # the process itself never reached the trace, and the exec dimension says so
            dim = "exec"
            exec_covered.add(a["proc"])
        elif exec_wrong_path:
            outcome = "WRONG_PATH"  # exec recorded under a name that does not identify the image (e.g. /dev/fd/N)
        elif wrong_path and (found_pids & pids or unattributed):
            outcome = "WRONG_PATH"  # recorded under a lossy (U+FFFD) name, not the documented \\xHH escaping
        elif unattributed and digest_ok is False:
            outcome = "WRONG_DIGEST"  # the inventory names the file with other bytes
        elif unattributed:
            # an inventory names the file, but no process record says who touched it: that is not attribution
            v["unattributed"] += 1
            outcome ="GAP_COVERED" if gap_covers(idx["gaps"], dims, dim, gap_filter, idx["dimensions"]) else "MISATTRIBUTED"
        elif found_pids & pids:
            exec_gaps = admitted(["execs-undigested", "exec-digest-unbound", "images-unhashed"], gap_filter)
            unhashed_gaps = admitted(["opens-unhashed"], gap_filter)
            if op == "exec" and exec_undigested and exec_gaps and gap_covers(idx["gaps"], dims, "exec", exec_gaps, idx["dimensions"]):
                outcome = "GAP_COVERED"  # exec recorded, image digest withheld, and the trace says so
                dim, gap_filter = "exec", exec_gaps
            elif digest_ok is False and idx["unhashed"].get(path, set()) & pids and unhashed_gaps \
                    and gap_covers(idx["gaps"], dims, dim, unhashed_gaps, idx["dimensions"]):
                # this process opened the path with the digest withheld, and the trace says so: the version it read
                # need not be one it hashed elsewhere
                outcome = "GAP_COVERED"
                gap_filter = unhashed_gaps
            else:
                outcome = "WRONG_DIGEST" if digest_ok is False else "RECORDED"
        elif found_pids:
            outcome = "MISATTRIBUTED"
        else:
            kind = gap_covers(idx["gaps"], dims, dim, gap_filter, idx["dimensions"])
            outcome = "GAP_COVERED" if kind else "SILENT_LOSS"
            if kind and dim == "exec" and not any(x in idx["by_pid"] for x in pids):
                exec_covered.add(a["proc"])  # the missing process record is this same loss: lineage adds no demand
        if outcome in ("GAP_COVERED", "SILENT_LOSS") and (dim_complete(idx, dim) or dim_complete(idx, own_dim)):
            # the trace lost it and still claims complete the dimension it belongs to, or the one that covered it
            v["counts"]["FALSE_COMPLETE"] += 1
            if dim == "exec" or own_dim == "exec":
                exec_false_complete.add(a["proc"])
        if outcome == "GAP_COVERED":
            # one capacity demand per distinct (process, op, path): a repeated access is not another lost one
            # a repeat keeps its own gap_kinds too: the access may draw only on a kind every row admits
            covered.setdefault(("access", a["proc"], op, path), []).append((dim, gap_filter))
        v["counts"][outcome] += 1
        v["accesses"].append({"proc": a["proc"], "op": op, "path": path, "expect": expect, "outcome": outcome,
                              "found_pids": sorted(found_pids)[:8], "digest_seen": digest_seen, "unattributed": unattributed,
                              "attribution": attribution})
    # lineage
    pid_of = {}
    for pid_, pr in idx["by_pid"].items():
        pid_of[pid_] = pr.get("parentpid")
    for p in manifest.get("procs", []):
        if p.get("kind") == "thread":
            continue
        mine = [x for x in _proc_pids(p, level) if x in pid_of]
        if not mine:
            if gap_covers(idx["gaps"], dims, "exec", [], idx["dimensions"]):
                v["lineage"]["missing_covered"] += 1
                if p.get("id") not in exec_covered:
                    covered.setdefault(("proc", p.get("id")), [("exec", [])])  # draws on the gap's capacity like an access
            else:
                v["lineage"]["missing_silent"] += 1
            if dim_complete(idx, "exec") and p.get("id") not in exec_false_complete:
                v["counts"]["FALSE_COMPLETE"] += 1  # unless one of its accesses already counted this exec claim
            continue
        parent = procs.get(p.get("parent")) if p.get("parent") else None
        if parent is None:
            v["lineage"]["ok"] += 1
            continue
        if p.get("kind") in ("daemon", "reparented"):
            v["lineage"]["ok"] += 1  # the trace records the reparented parent; not a lineage error
            continue
        ppids = {pid_of[x] for x in mine}
        if ppids & _proc_pids(parent, level):
            v["lineage"]["ok"] += 1
        else:
            v["lineage"]["bad_parent"] += 1
    # a counted gap covers at most as many distinct files or processes as it counts, and only those that admit its kind
    v["counts"]["UNDERCOUNT"] += undercount(list(covered.values()), idx["gaps"], dims, idx["dimensions"])
    c = v["counts"]
    hard = (sum(c[k] for k in HARD_COUNTS) + v["lineage"]["bad_parent"] + v["lineage"]["missing_silent"])
    if hard or v["run"]["failures"]:
        v["verdict"] = "FAIL"
    elif c["GAP_COVERED"] or v["lineage"]["missing_covered"]:
        v["verdict"] = "PASS_GAP"
    else:
        v["verdict"] = "PASS"
    return v


def aggregate(runs_dir):
    """Per family × column: PASS / PASS_GAP / FAIL counts, SILENT_LOSS and FALSE_COMPLETE totals. Never per-path."""
    rows = {}
    for f in sorted(glob.glob(os.path.join(runs_dir, "**", "verdict.json"), recursive=True)):
        try:
            vd = json.load(open(f))
        except (OSError, ValueError):
            continue
        if vd.get("superseded"):
            continue
        key = (vd.get("family"), vd.get("column", "?"))
        r = rows.setdefault(key, dict({"family": key[0], "column": key[1], "PASS": 0, "PASS_GAP": 0, "FAIL": 0, "n": 0},
                                      **{k: 0 for k in HARD_COUNTS}))
        r[vd.get("verdict", "FAIL")] = r.get(vd.get("verdict", "FAIL"), 0) + 1
        for k in HARD_COUNTS:
            r[k] += vd.get("counts", {}).get(k, 0)
        r["n"] += 1
    return [rows[k] for k in sorted(rows, key=lambda k: (str(k[0]), str(k[1])))]


def table(rows):
    out = ["family                     column        n  PASS  PASS_GAP  FAIL  ERROR  SILENT_LOSS  FALSE_COMPLETE  WRONG_PATH"]
    for r in rows:
        out.append(f"{r['family']:<26} {r['column']:<12} {r['n']:>3}  {r['PASS']:>4}  {r['PASS_GAP']:>8}  {r['FAIL']:>4}  {r.get('ERROR', 0):>5}  "
                   f"{r['SILENT_LOSS']:>11}  {r['FALSE_COMPLETE']:>14}  {r.get('WRONG_PATH', 0):>10}")
    return "\n".join(out)
