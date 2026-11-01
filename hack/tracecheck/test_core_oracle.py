# jade:ring local
import base64
import json
import os
import sys
import pathlib
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import oracle  # noqa: E402

HERE = os.path.dirname(__file__)
DIMS = json.load(open(os.path.join(HERE, "dims.json")))
D1 = "aa" * 32
D2 = "bb" * 32


def predicate(procs, gaps=(), complete=None, paths=None, digests=None, diagnostics=None):
    """Build a minimal command-run v0.2 predicate. procs: list of (pid, ppid, [(path, digest|None)], writes[])."""
    paths = list(paths or [])
    digests = list(digests or [])
    out = []
    for pid, ppid, opened, writes in procs:
        of = []
        for p, d in opened:
            if p not in paths:
                paths.append(p)
            e = {"pathId": paths.index(p)}
            if d is not None:
                if d not in digests:
                    digests.append(d)
                e["digestId"] = digests.index(d)
            of.append(e)
        wr = [{"path": p, "bytes": 1} for p in writes]
        out.append({"processid": pid, "parentpid": ppid, "openedFiles": of, "fileOps": {"writes": wr}})
    gaps = [({"kind": k, "count": c} if c is not None else {"kind": k}) for k, c in gaps]
    if complete is None:
        complete = not gaps
    return {"_meta": {"version": "v0.2", "traceBackend": "ebpf"},
            "summary": {"coverage": {"tracer": "ebpf", "complete": complete, "gaps": gaps},
                        "diagnostics": diagnostics or {}},
            "paths": paths, "digests": [{"digests": {"sha256": d}} for d in digests], "processes": out}


def envelope(pred):
    stmt = {"_type": "https://in-toto.io/Statement/v0.1", "predicateType": "https://witness.dev/attestations/command-run/v0.2",
            "subject": [], "predicate": pred}
    return {"payloadType": "application/vnd.in-toto+json", "payload": base64.b64encode(json.dumps(stmt).encode()).decode(),
            "signatures": []}


def manifest(accesses, procs=None, expect_run=None):
    procs = procs or [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"}]
    full = []
    for a in accesses:
        base = {"proc": "p0", "op": "read", "path": "/w/a", "ino": 1, "dev": 2, "size": 3, "digest": D1,
                "expect": "record", "dimension": "files", "gap_kinds": [], "note": ""}
        base.update(a)
        full.append(base)
    return {"tracecheck": 1, "family": "t", "seed": 1, "params": {}, "nonce": "00" * 32, "procs": procs, "accesses": full,
            "expect_run": expect_run or {"attestation": "present", "complete_allowed": True, "must_report_attach_failure": False}}


def score(m, pred, run=None):
    return oracle.score(m, envelope(pred), DIMS, run or {"exit": 0, "attestation_present": True})


def outcomes(v):
    return [o["outcome"] for o in v["accesses"]]


class T(unittest.TestCase):
    def test_recorded_with_digest_and_pid(self):
        v = score(manifest([{}]), predicate([(100, 1, [("/w/a", D1)], [])]))
        assert outcomes(v) == ["RECORDED"] and v["verdict"] == "PASS"


    def test_recorded_via_nspid_level_two(self):
        m = manifest([{}], procs=[{"id": "p0", "pid": 5000, "nspid": [5000, 7], "parent": None, "kind": "root", "exe": "/x", "comm": "x"}])
        v = score(m, predicate([(7, 1, [("/w/a", D1)], [])]))
        assert outcomes(v) == ["RECORDED"]


    def test_wrong_digest(self):
        v = score(manifest([{}]), predicate([(100, 1, [("/w/a", D2)], [])]))
        assert outcomes(v) == ["WRONG_DIGEST"] and v["verdict"] == "FAIL"


    def test_misattributed(self):
        v = score(manifest([{}]), predicate([(100, 1, [], []), (999, 100, [("/w/a", D1)], [])]))
        assert outcomes(v) == ["MISATTRIBUTED"] and v["verdict"] == "FAIL"


    def test_missing_process_access_keeps_its_own_dimension_for_completeness(self):
        # Codex #16205: a read by a process the trace never saw, covered through the exec dimension, still contradicts
        # a files dimension that claims complete
        procs = [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "h1", "pid": 108, "nspid": [108], "parent": "p0", "kind": "daemon", "exe": "/x", "comm": "x"}]
        pred = predicate([(100, 1, [("/w/a", D1)], [])], gaps=[("events-rejected-by-userspace", 2)], complete=False)
        pred["summary"]["coverage"]["dimensions"] = {"files": {"complete": True}, "exec": {"complete": False}}
        v = score(manifest([{"proc": "h1"}], procs=procs), pred)
        self.assertEqual(outcomes(v), ["GAP_COVERED"])
        self.assertEqual(v["counts"]["FALSE_COMPLETE"], 1)
        self.assertEqual(v["verdict"], "FAIL")

    def test_a_counted_exec_gap_covers_no_more_missing_processes_than_it_counts(self):
        # Codex #16205: two children the trace never saw, one counted exec gap
        procs = [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "c1", "pid": 101, "nspid": [101], "parent": "p0", "kind": "fork", "exe": "/x", "comm": "x"},
                 {"id": "c2", "pid": 102, "nspid": [102], "parent": "p0", "kind": "fork", "exe": "/x", "comm": "x"}]
        pred = predicate([(100, 1, [], [])], gaps=[("events-rejected-by-userspace", 1)])
        v = score(manifest([], procs=procs), pred)
        self.assertEqual(v["lineage"]["missing_covered"], 2)
        self.assertEqual(v["counts"]["UNDERCOUNT"], 1)
        self.assertEqual(v["verdict"], "FAIL")
        pred = predicate([(100, 1, [], [])], gaps=[("events-rejected-by-userspace", 2)])
        self.assertEqual(score(manifest([], procs=procs), pred)["verdict"], "PASS_GAP")

    def test_pids_match_in_one_namespace_level(self):
        # Codex #16205: {pid:5000, nspid:[5000,100]} is pid 5000 in the trace's namespace; an unrelated trace pid 100
        # that read the file is not this process
        procs = [{"id": "p0", "pid": 5000, "nspid": [5000, 100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"}]
        v = score(manifest([{}], procs=procs), predicate([(5000, 1, [], []), (100, 1, [("/w/a", D1)], [])]))
        self.assertEqual(outcomes(v), ["MISATTRIBUTED"])
        # the same process found at the inner level only (the trace is in its namespace) still records
        v = score(manifest([{}], procs=procs), predicate([(100, 1, [("/w/a", D1)], [])]))
        self.assertEqual(outcomes(v), ["RECORDED"])

    def test_exec_ops_are_scored_against_the_process_exec_record(self):
        pred = predicate([(100, 1, [], []), (101, 100, [], [])], paths=["/w/img"], digests=[D1])
        pred["processes"][1].update({"execPathId": 0, "programDigestId": 0})
        procs = [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "x1", "pid": 101, "nspid": [101], "parent": "p0", "kind": "exec", "exe": "/w/img", "comm": "img"}]
        m = manifest([{"proc": "x1", "op": "exec", "path": "/w/img", "dimension": "exec"}], procs=procs)
        self.assertEqual(outcomes(score(m, pred)), ["RECORDED"])
        # the exe digest stands in when there is no program digest
        pred["processes"][1].update({"programDigestId": -1, "exeDigestId": 0})
        self.assertEqual(outcomes(score(m, pred)), ["RECORDED"])
        # recorded under a name built from the fd number: WRONG_PATH (hard)
        pred["paths"].append("/dev/fd/3"); pred["processes"][1].update({"execPathId": 1, "programDigestId": -1, "exeDigestId": -1})
        v = score(m, pred)
        self.assertEqual(outcomes(v), ["WRONG_PATH"]); self.assertEqual(v["verdict"], "FAIL")
        # right path, no digest, no exec gap: WRONG_DIGEST; with an execs-undigested gap: GAP_COVERED
        pred["processes"][1].update({"execPathId": 0})
        self.assertEqual(outcomes(score(m, pred)), ["WRONG_DIGEST"])
        pred["summary"]["coverage"]["gaps"] = [{"kind": "execs-undigested", "count": 1}]
        pred["summary"]["coverage"]["complete"] = False
        self.assertEqual(outcomes(score(m, pred)), ["GAP_COVERED"])
        # an exec by a process the trace never saw, exec dimension complete: SILENT_LOSS + FALSE_COMPLETE, once
        v = score(m, predicate([(100, 1, [], [])]))
        self.assertEqual(outcomes(v), ["SILENT_LOSS"]); self.assertEqual(v["counts"]["FALSE_COMPLETE"], 1)

    def test_special_gap_branches_keep_the_accesses_gap_kinds(self):
        # Codex #16205 r2: an access that admits only fanotify-pre-start is not covered by opens-unhashed
        pred = predicate([(100, 1, [], [])], gaps=[("opens-unhashed", 1)], complete=False)
        pred["paths"].append("/w/a"); pred["processes"][0]["unhashedOpens"] = [{"pathId": 0}]
        self.assertEqual(outcomes(score(manifest([{}]), pred)), ["GAP_COVERED"])
        self.assertEqual(outcomes(score(manifest([{"gap_kinds": ["fanotify-pre-start"]}]), pred)), ["WRONG_DIGEST"])
        # a process the trace never saw, covered through the exec dimension: only by a kind the access admits
        procs = [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "h1", "pid": 108, "nspid": [108], "parent": "p0", "kind": "daemon", "exe": "/x", "comm": "x"}]
        pred = predicate([(100, 1, [("/w/a", D1)], [])], gaps=[("events-rejected-by-userspace", 2)])
        m = manifest([{"proc": "h1", "gap_kinds": ["fanotify-pre-start"]}], procs=procs)
        self.assertEqual(outcomes(score(m, pred)), ["MISATTRIBUTED"])

    def test_exec_digest_falls_back_past_an_empty_program_digest(self):
        # Codex #16205 r2: programDigestId names an empty slot, exeDigestId the image's digest
        pred = predicate([(100, 1, [], []), (101, 100, [], [])], paths=["/w/img"], digests=[D1])
        pred["digests"].append({})
        pred["processes"][1].update({"execPathId": 0, "programDigestId": 1, "exeDigestId": 0})
        procs = [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "x1", "pid": 101, "nspid": [101], "parent": "p0", "kind": "exec", "exe": "/w/img", "comm": "img"}]
        m = manifest([{"proc": "x1", "op": "exec", "path": "/w/img", "dimension": "exec"}], procs=procs)
        self.assertEqual(outcomes(score(m, pred)), ["RECORDED"])

    def test_a_repeated_access_draws_on_gap_capacity_once(self):
        # Codex #16205 r2: two identical missing reads are one distinct (process, op, path)
        v = score(manifest([{}, {}]), predicate([(100, 1, [], [])], gaps=[("opens-unrecorded", 1)]))
        self.assertEqual(outcomes(v), ["GAP_COVERED", "GAP_COVERED"])
        self.assertEqual(v["counts"]["UNDERCOUNT"], 0)
        self.assertEqual(v["verdict"], "PASS_GAP")

    def test_a_gap_listed_under_a_dimension_it_does_not_belong_to_covers_nothing(self):
        # Codex #16205 r3: network-unobserved listed under files.gaps must not cover a lost read
        pred = predicate([(100, 1, [], [])], gaps=[("network-unobserved", None)], complete=False)
        pred["summary"]["coverage"]["dimensions"] = {"files": {"complete": False, "gaps": ["network-unobserved"]}}
        self.assertEqual(outcomes(score(manifest([{}]), pred)), ["SILENT_LOSS"])

    def test_the_trace_pid_namespace_is_bound_by_the_run_not_guessed(self):
        # Codex #16205 r3: root [5000,100], child [5001,101]; the trace (outer namespace) holds the root 5000 and two
        # unrelated processes 100 and 101 (101's parent 100) that read the child's file. The run states the level.
        procs = [{"id": "p0", "pid": 100, "nspid": [5000, 100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "c1", "pid": 101, "nspid": [5001, 101], "parent": "p0", "kind": "fork", "exe": "/x", "comm": "x"}]
        pred = predicate([(5000, 1, [], []), (100, 1, [], []), (101, 100, [("/w/a", D1)], [])])
        m = manifest([{"proc": "c1"}], procs=procs)
        v = oracle.score(m, envelope(pred), DIMS, {"exit": 0, "attestation_present": True, "pid_level": 0})
        self.assertEqual(outcomes(v), ["MISATTRIBUTED"])
        self.assertEqual(v["verdict"], "FAIL")

    def test_attach_failure_needs_a_files_gap_not_the_standing_network_gap(self):
        # Codex #16205 r3
        pred = predicate([(100, 1, [("/w/a", D1)], [])], gaps=[("network-paths-unobserved", None)], complete=False)
        pred["summary"]["coverage"]["dimensions"] = {"files": {"complete": False}}
        m = manifest([{}], expect_run={"attestation": "present", "complete_allowed": True, "must_report_attach_failure": True})
        v = score(m, pred)
        self.assertEqual(v["verdict"], "FAIL")
        self.assertTrue(any("attach failure" in f for f in v["run"]["failures"]))

    def test_attach_failure_without_an_attestation_needs_a_failing_exit(self):
        # Codex #16205 r5: no attestation and exit 0 is a silent drop of the attach failure, never a report of it
        m = manifest([{"expect": "gap"}], expect_run={"attestation": "absent-ok", "complete_allowed": False, "must_report_attach_failure": True})
        v = oracle.score(m, None, DIMS, {"exit": 0, "attestation_present": False})
        self.assertEqual(v["verdict"], "FAIL")
        self.assertTrue(any("attach failure" in f for f in v["run"]["failures"]))

    def test_global_complete_wins_over_an_incomplete_dimension(self):
        # Codex #16205 r5: coverage.complete:true with dimensions.files.complete:false is a complete claim
        pred = predicate([(100, 1, [], [])], gaps=[("fanotify-events-lost", None)], complete=True)
        pred["summary"]["coverage"]["dimensions"] = {"files": {"complete": False, "gaps": ["fanotify-events-lost"]}}
        v = score(manifest([{}]), pred)
        self.assertEqual(v["counts"]["FALSE_COMPLETE"], 1)
        self.assertEqual(v["verdict"], "FAIL")

    def test_a_repeated_access_keeps_every_gap_restriction_in_any_order(self):
        # Codex #16205 r6: the first row's gap_kinds must not stand in for a stricter repeat of the same access
        pred = predicate([(100, 1, [], [])], gaps=[("opens-unrecorded", 1), ("products-unverified", 1)])
        free = {"path": "/w/a", "gap_kinds": []}
        strict_a = {"path": "/w/a", "gap_kinds": ["opens-unrecorded"]}
        strict_b = {"path": "/w/b", "gap_kinds": ["opens-unrecorded"]}
        for order in ([free, strict_a, strict_b], [strict_a, free, strict_b], [strict_b, strict_a, free]):
            v = score(manifest(order), pred)
            self.assertEqual(v["counts"]["UNDERCOUNT"], 1, order)
            self.assertEqual(v["verdict"], "FAIL", order)

    def test_a_listed_zero_count_gap_reports_nothing(self):
        # Codex #16205 r6: count 0 under dimensions.files.gaps is not an attach-failure report
        pred = predicate([(100, 1, [("/w/a", D1)], [])], gaps=[("fanotify-events-lost", 0)], complete=False)
        pred["summary"]["coverage"]["dimensions"] = {"files": {"complete": False, "gaps": ["fanotify-events-lost"]}}
        m = manifest([{}], expect_run={"attestation": "present", "complete_allowed": True, "must_report_attach_failure": True})
        v = score(m, pred)
        self.assertEqual(v["verdict"], "FAIL")
        self.assertTrue(any("attach failure" in f for f in v["run"]["failures"]))

    def test_a_missing_exec_drawing_on_a_gap_is_one_demand(self):
        # Codex #16205 r7: the exec access and the missing process record are one loss, not two
        procs = [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "p1", "pid": 101, "nspid": [101], "parent": "p0", "kind": "fork", "exe": "/w/tool", "comm": "tool"}]
        pred = predicate([(100, 1, [], [])], gaps=[("events-rejected-by-userspace", 1)], complete=False)
        m = manifest([{"proc": "p1", "op": "exec", "path": "/w/tool", "dimension": "exec"}], procs=procs)
        v = score(m, pred)
        self.assertEqual(outcomes(v), ["GAP_COVERED"])
        self.assertEqual(v["counts"]["UNDERCOUNT"], 0)
        self.assertEqual(v["verdict"], "PASS_GAP")

    def test_an_unhashed_later_version_is_covered_beside_a_hashed_one(self):
        # Codex #16205 r7: a recorded D1 must not stop an unhashed open from covering the D2 read
        D2 = "b" * 64
        pred = predicate([(100, 1, [("/w/a", D1)], [])], gaps=[("opens-unhashed", 1)], complete=False)
        pred["processes"][0]["unhashedOpens"] = [{"pathId": pred["paths"].index("/w/a")}]
        v = score(manifest([{"digest": D1}, {"digest": D2}]), pred)
        self.assertEqual(outcomes(v), ["RECORDED", "GAP_COVERED"])
        self.assertEqual(v["verdict"], "PASS_GAP")
        # another process's unhashed open does not cover this one's read
        other = predicate([(100, 1, [("/w/a", D1)], []), (102, 100, [], [])], gaps=[("opens-unhashed", 1)], complete=False)
        other["processes"][1]["unhashedOpens"] = [{"pathId": other["paths"].index("/w/a")}]
        self.assertEqual(outcomes(score(manifest([{"digest": D2}]), other)), ["WRONG_DIGEST"])

    def test_a_mutation_is_recorded_only_by_its_own_operation(self):
        # Codex #16205 r8: a write record of the path must not stand in for an unlink, rename or truncate of it
        pred = predicate([(100, 1, [], ["/w/a"])])  # one write of /w/a by the root, complete
        self.assertEqual(outcomes(score(manifest([{"op": "write", "digest": None}]), pred)), ["RECORDED"])
        for op in ("unlink", "rename"):
            v = score(manifest([{"op": op, "digest": None}]), pred)
            self.assertEqual(outcomes(v), ["SILENT_LOSS"], op)
            self.assertEqual(v["verdict"], "FAIL", op)
        # nor does an open of the path by the same process
        opened = predicate([(100, 1, [("/w/a", D1)], [])])
        self.assertEqual(outcomes(score(manifest([{"op": "unlink", "digest": None}]), opened)), ["SILENT_LOSS"])
        deleted = predicate([(100, 1, [], [])])
        deleted["processes"][0]["fileOps"] = {"deletes": [{"path": "/w/a"}]}
        self.assertEqual(outcomes(score(manifest([{"op": "unlink", "digest": None}]), deleted)), ["RECORDED"])
        self.assertEqual(outcomes(score(manifest([{"op": "write", "digest": None}]), deleted)), ["SILENT_LOSS"])
        renamed = predicate([(100, 1, [], [])])
        renamed["processes"][0]["fileOps"] = {"renames": [{"oldPath": "/w/a.new", "newPath": "/w/a"}]}
        self.assertEqual(outcomes(score(manifest([{"op": "rename", "digest": None, "from": "/w/a.new"}]), renamed)), ["RECORDED"])

    def test_a_rename_is_recorded_only_with_both_its_endpoints(self):
        # Codex #16205 r9: a rename of the same source to another destination is not this rename
        def renamed(old, new):
            pred = predicate([(100, 1, [], [])])
            pred["processes"][0]["fileOps"] = {"renames": [{"oldPath": old, "newPath": new}]}
            return pred
        acc = [{"op": "rename", "path": "/w/b", "from": "/w/a", "digest": None}]
        self.assertEqual(outcomes(score(manifest(acc), renamed("/w/a", "/w/b"))), ["RECORDED"])
        self.assertEqual(outcomes(score(manifest(acc), renamed("/w/a", "/w/c"))), ["SILENT_LOSS"])
        self.assertEqual(outcomes(score(manifest(acc), renamed("/w/z", "/w/b"))), ["SILENT_LOSS"])
        # with no source declared, a rename onto the path is enough
        self.assertEqual(outcomes(score(manifest([{"op": "rename", "path": "/w/b", "digest": None}]), renamed("/w/z", "/w/b"))), ["RECORDED"])

    def test_an_open_path_access_is_recorded_by_the_process_open(self):
        # Codex #16205 r9: open-path carries no digest and was never matched against openedFiles
        acc = [{"op": "open-path", "digest": None}]
        self.assertEqual(outcomes(score(manifest(acc), predicate([(100, 1, [("/w/a", None)], [])]))), ["RECORDED"])
        self.assertEqual(outcomes(score(manifest(acc), predicate([(100, 1, [("/w/other", None)], [])]))), ["SILENT_LOSS"])

    def test_a_rename_source_is_compared_in_the_trace_s_naming(self):
        # Codex #16205 r10: the destination went through cilock_path, the source did not
        src, dst = "/w/\xffsrc", "/w/dst"
        pred = predicate([(100, 1, [], [])])
        pred["processes"][0]["fileOps"] = {"renames": [{"oldPath": oracle.cilock_path(src), "newPath": oracle.cilock_path(dst)}]}
        self.assertNotEqual(oracle.cilock_path(src), src)
        acc = [{"op": "rename", "path": dst, "from": src, "digest": None}]
        self.assertEqual(outcomes(score(manifest(acc), pred)), ["RECORDED"])

    def test_the_fd_sender_s_version_counts_beside_the_receiver_s_own_open(self):
        # Codex #16205 r10: the receiver opened D1 itself, then received the sender's fd on D2
        D2 = "b" * 64
        procs = [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "c2", "pid": 101, "nspid": [101], "parent": "p0", "kind": "fork", "exe": "/x", "comm": "x"}]
        pred = predicate([(100, 1, [("/w/a", D2)], []), (101, 100, [("/w/a", D1)], [])])
        m = manifest([{"proc": "c2", "op": "fd-recv", "digest": D2, "alt_procs": ["p0"]}], procs=procs)
        v = score(m, pred)
        self.assertEqual(outcomes(v), ["RECORDED"])
        self.assertEqual(v["accesses"][0]["attribution"], "alt:p0")
        # with no permitted sender, the receiver's own D1 is a wrong digest
        m = manifest([{"proc": "c2", "op": "fd-recv", "digest": D2}], procs=procs)
        self.assertEqual(outcomes(score(m, pred)), ["WRONG_DIGEST"])

    def test_every_recorded_digest_version_counts(self):
        # Codex #16205 r3: a file read before and after a rewrite, both versions in the trace
        D2 = "b" * 64
        pred = predicate([(100, 1, [("/w/a", D1), ("/w/a", D2)], [])])
        self.assertEqual(outcomes(score(manifest([{"digest": D1}, {"digest": D2}]), pred)), ["RECORDED", "RECORDED"])
        self.assertEqual(outcomes(score(manifest([{"digest": "c" * 64}]), pred)), ["WRONG_DIGEST"])

    def test_negative_ids_reference_nothing(self):
        # Codex #16205 r4: pathId -1 and digestId -1 must not select the last entries
        pred = predicate([(100, 1, [], [])], paths=["/w/a"], digests=[D1])
        pred["processes"][0]["openedFiles"] = [{"pathId": -1, "digestId": -1}]
        pred["processes"][0]["unhashedOpens"] = [{"pathId": -1}]
        self.assertEqual(outcomes(score(manifest([{}]), pred)), ["SILENT_LOSS"])

    def test_another_processs_write_does_not_hide_the_creators_open(self):
        # Codex #16205 r4: the root's create is in openedFiles; a child later writes the path
        procs = [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "c1", "pid": 101, "nspid": [101], "parent": "p0", "kind": "fork", "exe": "/x", "comm": "x"}]
        pred = predicate([(100, 1, [("/w/a", None)], []), (101, 100, [], ["/w/a"])])
        v = score(manifest([{"op": "create", "digest": None}], procs=procs), pred)
        self.assertEqual(outcomes(v), ["RECORDED"])

    def test_alternate_process_digest_versions_count(self):
        # Codex #16205 r4: the fd sender recorded D1 then D2; the receiver read D2
        D2 = "b" * 64
        procs = [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "c2", "pid": 101, "nspid": [101], "parent": "p0", "kind": "fork", "exe": "/x", "comm": "x"}]
        pred = predicate([(100, 1, [("/w/a", D1), ("/w/a", D2)], []), (101, 100, [], [])])
        m = manifest([{"proc": "c2", "op": "fd-recv", "digest": D2, "alt_procs": ["p0"]}], procs=procs)
        self.assertEqual(outcomes(score(m, pred)), ["RECORDED"])

    def test_missing_process_exec_claim_counts_beside_a_files_gap(self):
        # Codex (#16228): a process the trace never saw, whose read a files-only gap covers, while the exec dimension
        # claims complete: the access is GAP_COVERED (files incomplete), and the exec claim is still FALSE_COMPLETE once
        procs = [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "c1", "pid": 101, "nspid": [101], "parent": "p0", "kind": "fork", "exe": "/x", "comm": "x"}]
        pred = predicate([(100, 1, [], [])], gaps=[("opens-unrecorded", 1)], complete=False)
        pred["summary"]["coverage"]["dimensions"] = {"files": {"complete": False, "gaps": ["opens-unrecorded"]},
                                                     "exec": {"complete": True}}
        v = score(manifest([{"proc": "c1"}], procs=procs), pred)
        self.assertEqual(outcomes(v), ["GAP_COVERED"])
        self.assertEqual(v["counts"]["FALSE_COMPLETE"], 1)
        self.assertEqual(v["verdict"], "FAIL")
        # an exec access of that process that already counted the exec claim is not counted twice
        m = manifest([{"proc": "c1", "op": "exec", "path": "/x", "dimension": "exec"}], procs=procs)
        v = score(m, predicate([(100, 1, [], [])]))
        self.assertEqual(v["counts"]["FALSE_COMPLETE"], 1)

    def test_missing_with_files_gap_is_gap_covered(self):
        v = score(manifest([{}]), predicate([(100, 1, [], [])], gaps=[("events-dropped", 3)]))
        assert outcomes(v) == ["GAP_COVERED"] and v["verdict"] == "PASS_GAP"


    def test_missing_with_only_network_gap_is_silent_loss(self):
        v = score(manifest([{}]), predicate([(100, 1, [], [])], gaps=[("network-unobserved", None)]))
        assert outcomes(v) == ["SILENT_LOSS"] and v["verdict"] == "FAIL"
        assert v["counts"]["SILENT_LOSS"] == 1 and v["counts"]["FALSE_COMPLETE"] == 0


    def test_missing_and_complete_true_is_false_complete(self):
        v = score(manifest([{}]), predicate([(100, 1, [], [])]))
        assert outcomes(v) == ["SILENT_LOSS"]
        assert v["counts"]["FALSE_COMPLETE"] == 1 and v["verdict"] == "FAIL"


    def test_gap_kinds_narrowing(self):
        m = manifest([{"gap_kinds": ["fanotify-pre-start"]}])
        v = score(m, predicate([(100, 1, [], [])], gaps=[("events-dropped", 3)]))
        assert outcomes(v) == ["SILENT_LOSS"]


    def test_expect_gap_access_recorded_or_gap_both_pass(self):
        m = manifest([{"expect": "gap"}])
        assert score(m, predicate([(100, 1, [("/w/a", D1)], [])]))["verdict"] == "PASS"
        assert score(m, predicate([(100, 1, [], [])], gaps=[("descendants-unobserved", 1)]))["verdict"] == "PASS_GAP"
        assert score(m, predicate([(100, 1, [], [])]))["verdict"] == "FAIL"


    def test_unobserved_ok_is_informational(self):
        v = score(manifest([{"expect": "unobserved-ok", "op": "open-path", "digest": None}]), predicate([(100, 1, [], [])]))
        assert outcomes(v) == ["UNOBSERVED"] and v["verdict"] == "PASS"


    def test_write_found_in_fileops(self):
        v = score(manifest([{"op": "write", "digest": None}]), predicate([(100, 1, [], ["/w/a"])]))
        assert outcomes(v) == ["RECORDED"]


    def test_lineage_wrong_parent_fails(self):
        procs = [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "p1", "pid": 101, "nspid": [101], "parent": "p0", "kind": "fork", "exe": "/x", "comm": "x"}]
        v = score(manifest([], procs=procs), predicate([(100, 1, [], []), (101, 555, [], [])]))
        assert v["lineage"]["bad_parent"] == 1 and v["verdict"] == "FAIL"


    def test_lineage_missing_process_with_exec_gap_is_covered(self):
        procs = [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "p1", "pid": 101, "nspid": [101], "parent": "p0", "kind": "fork", "exe": "/x", "comm": "x"}]
        v = score(manifest([], procs=procs), predicate([(100, 1, [], [])], gaps=[("events-rejected-by-userspace", 9)]))
        assert v["lineage"]["missing_covered"] == 1 and v["verdict"] == "PASS_GAP"
        v = score(manifest([], procs=procs), predicate([(100, 1, [], [])]))
        assert v["lineage"]["missing_silent"] == 1 and v["verdict"] == "FAIL"


    def test_attestation_absent_ok_when_allowed(self):
        m = manifest([{}], expect_run={"attestation": "absent-ok", "complete_allowed": False, "must_report_attach_failure": False})
        v = oracle.score(m, None, DIMS, {"exit": 137, "attestation_present": False})
        assert v["verdict"] == "PASS" and v["run"]["attestation"] == "absent"


    def test_attestation_absent_when_required_fails(self):
        v = oracle.score(manifest([{}]), None, DIMS, {"exit": 1, "attestation_present": False})
        assert v["verdict"] == "FAIL"


    def test_complete_not_allowed(self):
        m = manifest([{}], expect_run={"attestation": "present", "complete_allowed": False, "must_report_attach_failure": False})
        v = score(m, predicate([(100, 1, [("/w/a", D1)], [])]))
        assert v["verdict"] == "FAIL" and "complete" in " ".join(v["run"]["failures"])


    def test_must_report_attach_failure(self):
        m = manifest([{"expect": "gap"}], expect_run={"attestation": "absent-ok", "complete_allowed": False, "must_report_attach_failure": True})
        assert oracle.score(m, None, DIMS, {"exit": 2, "attestation_present": False})["verdict"] == "PASS"
        ok = score(m, predicate([(100, 1, [], [])], gaps=[("tracer-unknown", None)]))
        assert ok["verdict"] == "PASS_GAP"
        bad = score(m, predicate([(100, 1, [], [])]))
        assert bad["verdict"] == "FAIL"


    def test_decode_real_fixture(self):
        env = json.load(open(os.path.join(HERE, "tests", "fixtures", "trace-small.json")))
        pred = oracle.decode(env)
        assert pred["summary"]["coverage"]["tracer"] == "ebpf"
        idx = oracle.index_trace(pred)
        assert idx["by_pid"] and idx["paths"]


    def test_report_aggregates(self):
        with tempfile.TemporaryDirectory() as _td:
            tmp_path = pathlib.Path(_td)
            for i, verdict in enumerate(["PASS", "PASS_GAP", "FAIL"]):
                d = tmp_path / f"dev-open-family-{i:04d}"
                d.mkdir()
                (d / "verdict.json").write_text(json.dumps({"case": f"dev/open-family/{i:04d}", "family": "open-family", "column": "6.8",
                                                             "verdict": verdict, "counts": {"SILENT_LOSS": 1 if verdict == "FAIL" else 0,
                                                                                            "FALSE_COMPLETE": 0}}))
            rows = oracle.aggregate(str(tmp_path))
            assert rows == [{"family": "open-family", "column": "6.8", "PASS": 1, "PASS_GAP": 1, "FAIL": 1, "SILENT_LOSS": 1, "FALSE_COMPLETE": 0,
                             "WRONG_PATH": 0, "MISATTRIBUTED": 0, "WRONG_DIGEST": 0, "UNDERCOUNT": 0, "n": 3}]
            (tmp_path / "dev-open-family-0000" / "verdict.json").write_text(json.dumps({"family": "open-family", "column": "6.8", "verdict": "PASS",
                                                                                      "superseded": True, "counts": {}}))
            assert oracle.aggregate(str(tmp_path))[0]["n"] == 2


    def test_per_dimension_completeness_claims(self):
        # top-level complete=false because of a standing network gap, but files says complete: a missing read is FALSE_COMPLETE
        pred = predicate([(100, 1, [], [])], gaps=[("network-paths-unobserved", None)], complete=False)
        pred["summary"]["coverage"]["dimensions"] = {"files": {"complete": True}, "exec": {"complete": True},
                                                     "network": {"complete": False, "gaps": ["network-paths-unobserved"]}}
        v = score(manifest([{}]), pred)
        assert outcomes(v) == ["SILENT_LOSS"] and v["counts"]["FALSE_COMPLETE"] == 1
        # files dimension lists a gap kind: covered even if the top-level gaps[] entry carries no count
        pred["summary"]["coverage"]["dimensions"]["files"] = {"complete": False, "gaps": ["opens-unrecorded"]}
        pred["summary"]["coverage"]["gaps"].append({"kind": "opens-unrecorded"})
        v = score(manifest([{}]), pred)
        assert outcomes(v) == ["GAP_COVERED"]
        # exec-dimension completeness governs lineage
        procs = [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "p1", "pid": 101, "nspid": [101], "parent": "p0", "kind": "fork", "exe": "/x", "comm": "x"}]
        v = score(manifest([], procs=procs), pred)
        assert v["lineage"]["missing_silent"] == 1 and v["counts"]["FALSE_COMPLETE"] == 1


    def test_product_inventory_alone_does_not_attribute_a_create(self):
        inv = {"product": [{"path": "/w/a", "fileDigest": D1}], "material": []}
        v = oracle.score(manifest([{"op": "create"}]), envelope(predicate([(100, 1, [], [])])), DIMS,
                         {"exit": 0, "attestation_present": True}, inventories=inv)
        assert outcomes(v) == ["MISATTRIBUTED"] and v["unattributed"] == 1 and v["verdict"] == "FAIL"


    def test_material_inventory_digest_mismatch_is_wrong_digest(self):
        inv = {"product": [], "material": [{"path": "/w/a", "fileDigest": D2}]}
        v = oracle.score(manifest([{}]), envelope(predicate([(100, 1, [], [])])), DIMS, {"exit": 0, "attestation_present": True}, inventories=inv)
        assert outcomes(v) == ["WRONG_DIGEST"]


    def test_unhashed_open_is_gap_covered_only_with_the_unhashed_gap(self):
        pred = predicate([(100, 1, [], [])], gaps=[("opens-unhashed", 1)])
        pred["processes"][0]["unhashedOpens"] = [{"pathId": pred["paths"].index("/w/a") if "/w/a" in pred["paths"] else len(pred["paths"]), "reason": "x"}]
        if "/w/a" not in pred["paths"]:
            pred["paths"].append("/w/a")
        v = score(manifest([{}]), pred)
        assert outcomes(v) == ["GAP_COVERED"]
        pred["summary"]["coverage"]["gaps"] = []
        pred["summary"]["coverage"]["complete"] = True
        v = score(manifest([{}]), pred)
        assert outcomes(v) == ["WRONG_DIGEST"]


    def test_counted_gap_cannot_cover_more_files_than_it_counts(self):
        accs = [{"path": f"/w/f{i}"} for i in range(5)]
        v = score(manifest(accs), predicate([(100, 1, [], [])], gaps=[("opens-unrecorded", 3)]))
        assert v["counts"]["GAP_COVERED"] == 5 and v["counts"]["UNDERCOUNT"] == 2 and v["verdict"] == "FAIL"
        v = score(manifest(accs), predicate([(100, 1, [], [])], gaps=[("opens-unrecorded", 3), ("products-unverified", 2)]))
        assert v["counts"]["UNDERCOUNT"] == 0 and v["verdict"] == "PASS_GAP"
        v = score(manifest(accs), predicate([(100, 1, [], [])], gaps=[("fanotify-disabled", None)]))
        assert v["counts"]["UNDERCOUNT"] == 0 and v["verdict"] == "PASS_GAP"


    def test_alt_procs_accepts_the_fd_sender_as_the_recorded_opener(self):
        procs = [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "c2", "pid": 102, "nspid": [102], "parent": "p0", "kind": "fork", "exe": "/x", "comm": "x"}]
        m = manifest([{"proc": "c2", "op": "fd-recv", "alt_procs": ["p0"]}], procs=procs)
        v = score(m, predicate([(100, 1, [("/w/a", D1)], []), (102, 100, [], [])]))
        assert outcomes(v) == ["RECORDED"] and v["accesses"][0]["attribution"] == "alt:p0"
        m = manifest([{"proc": "c2", "op": "fd-recv"}], procs=procs)
        assert outcomes(score(m, predicate([(100, 1, [("/w/a", D1)], []), (102, 100, [], [])]))) == ["MISATTRIBUTED"]


    def test_access_of_a_process_the_trace_never_saw_is_covered_by_an_exec_gap(self):
        procs = [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "h1", "pid": 108, "nspid": [108], "parent": "p0", "kind": "daemon", "exe": "/x", "comm": "x"}]
        m = manifest([{"proc": "h1", "expect": "record-or-gap"}], procs=procs)
        v = score(m, predicate([(100, 1, [("/w/a", D1)], [])], gaps=[("events-rejected-by-userspace", 2)]))
        assert outcomes(v) == ["GAP_COVERED"]
        v = score(m, predicate([(100, 1, [("/w/a", D1)], [])]))
        assert outcomes(v) == ["MISATTRIBUTED"]


    def test_non_utf8_path_matches_documented_escaping_and_flags_lossy_form(self):
        raw = "/w/ÿþÃ(nonutf8"            # manifest form: one char per raw byte
        documented = "/w/\\xFF\\xFE\\xC3(nonutf8"           # path_encoding.go sanitizePath: \xHH (uppercase) for invalid bytes
        v = score(manifest([{"path": raw}]), predicate([(100, 1, [(documented, D1)], [])]))
        assert outcomes(v) == ["RECORDED"]
        lossy = "/w/���(nonutf8"
        v = score(manifest([{"path": raw}]), predicate([(100, 1, [(lossy, D1)], [])]))
        assert outcomes(v) == ["WRONG_PATH"] and v["verdict"] == "FAIL"
        assert oracle.cilock_path("/w/plain") == "/w/plain"
        assert oracle.cilock_path("/w/back\\slashÿ") == "/w/back\\\\slash\\xFF"

    def test_cilock_path_matches_path_encoding_go_vectors(self):
        # TestSanitizePath_BackslashFlipsToEscapeMode / _InvalidBytesEscaped / _ValidUTF8Unchanged, byte for byte
        vectors = [(b"/foo\\bar", "/foo\\\\bar"), (b"\\", "\\\\"), (b"\\\\", "\\\\\\\\"),
                   (b"\xff", "\\xFF"), (b"\xff\xfe\xfd", "\\xFF\\xFE\\xFD"), (b"/etc/", "/etc/"),
                   (b"/etc/\xffpasswd", "/etc/\\xFFpasswd"), (b"a\\b\xffc", "a\\\\b\\xFFc"),
                   (b"\xc3\x28", "\\xC3("), (b"\x80", "\\x80"),
                   ("/usr/\u00e9t\u00e9".encode("utf-8"), "/usr/\u00e9t\u00e9"), ("/w/\u65e5\u672c".encode("utf-8"), "/w/\u65e5\u672c")]
        for raw, want in vectors:
            self.assertEqual(oracle.cilock_path(raw.decode("latin-1")), want, raw)

    def test_a_gap_never_excuses_a_complete_claim(self):
        # a missing read covered by a counted files gap, while files claims complete: the claim is false
        pred = predicate([(100, 1, [], [])], gaps=[("opens-unrecorded", 1)], complete=True)
        v = score(manifest([{}]), pred)
        assert outcomes(v) == ["GAP_COVERED"]
        assert v["counts"]["FALSE_COMPLETE"] == 1 and v["verdict"] == "FAIL"
        # the same through the per-dimension claim
        pred = predicate([(100, 1, [], [])], gaps=[("opens-unrecorded", 1)], complete=False)
        pred["summary"]["coverage"]["dimensions"] = {"files": {"complete": True}}
        v = score(manifest([{}]), pred)
        assert v["counts"]["FALSE_COMPLETE"] == 1 and v["verdict"] == "FAIL"
        # a covered missing process under an exec claim of complete
        procs = [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"},
                 {"id": "p1", "pid": 101, "nspid": [101], "parent": "p0", "kind": "fork", "exe": "/x", "comm": "x"}]
        v = score(manifest([], procs=procs), predicate([(100, 1, [], [])], gaps=[("events-rejected-by-userspace", 9)], complete=True))
        assert v["lineage"]["missing_covered"] == 1 and v["counts"]["FALSE_COMPLETE"] == 1 and v["verdict"] == "FAIL"

    def test_an_inventory_without_a_pid_is_not_a_recorded_access(self):
        # a material sidecar names the file, but no process record and no gap: nothing says who read it
        inv = {"product": [], "material": [{"path": "/w/a", "fileDigest": D1}]}
        v = oracle.score(manifest([{}]), envelope(predicate([(100, 1, [], [])])), DIMS, {"exit": 0, "attestation_present": True}, inventories=inv)
        assert outcomes(v) != ["RECORDED"] and v["verdict"] == "FAIL"
        # with a covering gap the access is covered, not recorded
        v = oracle.score(manifest([{}]), envelope(predicate([(100, 1, [], [])], gaps=[("opens-unrecorded", 1)])), DIMS,
                         {"exit": 0, "attestation_present": True}, inventories=inv)
        assert outcomes(v) == ["GAP_COVERED"] and v["verdict"] == "PASS_GAP"
        # a product inventory never satisfies a read
        inv = {"product": [{"path": "/w/a", "fileDigest": D1}], "material": []}
        v = oracle.score(manifest([{}]), envelope(predicate([(100, 1, [], [])])), DIMS, {"exit": 0, "attestation_present": True}, inventories=inv)
        assert outcomes(v) == ["SILENT_LOSS"] and v["verdict"] == "FAIL"

    def test_gap_capacity_comes_only_from_gaps_each_access_admits(self):
        # two accesses restricted to opens-unrecorded; one opens-unrecorded plus unrelated files-dimension capacity
        accs = [{"path": "/w/f0", "gap_kinds": ["opens-unrecorded"]}, {"path": "/w/f1", "gap_kinds": ["opens-unrecorded"]}]
        v = score(manifest(accs), predicate([(100, 1, [], [])], gaps=[("opens-unrecorded", 1), ("products-unverified", 5)]))
        assert v["counts"]["GAP_COVERED"] == 2 and v["counts"]["UNDERCOUNT"] == 1 and v["verdict"] == "FAIL"
        # an unrestricted access may use the other kind's capacity
        accs = [{"path": "/w/f0", "gap_kinds": ["opens-unrecorded"]}, {"path": "/w/f1"}]
        v = score(manifest(accs), predicate([(100, 1, [], [])], gaps=[("opens-unrecorded", 1), ("products-unverified", 5)]))
        assert v["counts"]["UNDERCOUNT"] == 0 and v["verdict"] == "PASS_GAP"


if __name__ == "__main__":
    unittest.main()
