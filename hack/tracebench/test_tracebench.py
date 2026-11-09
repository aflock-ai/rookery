# jade:ring local
"""Unit tests for the parts of tracebench that decide: the evidence-fidelity gate and the statistics.
Run: python3 -m unittest test_tracebench   (no cilock, no root, no Linux needed)
"""
import random
import unittest

import tracebench as tb

# Receipts are verified against the benchmark key (tb.key()), so the tests sign with one in a temp work dir.
import pathlib as _pl, tempfile as _tf
tb.WORK = _pl.Path(_tf.mkdtemp())


def signed(obj):
    """A DSSE envelope of obj signed with the benchmark key, as cilock writes one."""
    import base64, json, subprocess, tempfile
    ptype = "application/vnd.in-toto+json"
    body = json.dumps(obj).encode()
    with tempfile.NamedTemporaryFile() as f:
        f.write(tb.pae(ptype, body)); f.flush()
        sig = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(tb.key()), "-rawin", "-in", f.name],
                             check=True, capture_output=True).stdout
    return json.dumps({"payloadType": ptype, "payload": base64.b64encode(body).decode(),
                       "signatures": [{"keyid": "", "sig": base64.b64encode(sig).decode()}]})


def evidence(**kw):
    base = {"exitcode": 0, "cmdlines": {"gcc -c a.c", "make"}, "programs": {"gcc", "make"}, "subjects": {},
            "products": {"app": "d1"}, "materials": {"a.c": "m1"}, "gaps": set(),
            "processes": 10, "execs": 4}
    base.update(kw)
    return base


class Normalize(unittest.TestCase):
    def test_replaces_only_the_run_dir(self):
        self.assertEqual(tb.normalize("gcc -c /tmp/tb/run-7/src/u12.c -o obj/u12.o", "/tmp/tb/run-7"),
                         "gcc -c $RUN/src/u12.c -o obj/u12.o")

    # Codex review of #12595: command lines were number-normalized, so gcc -c src/u1.c and src/u2.c became
    # one entry and a candidate could lose all but one compiler command and still pass.
    def test_numbered_commands_stay_distinct_and_losing_one_fails(self):
        import base64, json, pathlib, tempfile
        def receipt(d, cmds):
            stmt = {"subject": [], "predicate": {"attestations": [{
                "type": "https://aflock.ai/attestations/command-run/v0.2",
                "attestation": {"exitcode": 0, "cmdlines": cmds, "comms": ["gcc"],
                                "summary": {"totals": {"processes": 300, "execs": 300}}}}]}}
            r = pathlib.Path(d) / "r.json"
            r.write_text(signed(stmt))
            return tb.evidence(r, d)
        with tempfile.TemporaryDirectory() as d:
            cmds = [f"gcc -O1 -c {d}/src/u{i}.c -o obj/u{i}.o" for i in range(300)]
            full = receipt(d, cmds)
            self.assertEqual(len(full["cmdlines"]), 300)
            ref = tb.stable([full, receipt(d, cmds)])
            self.assertTrue(any("cmdlines" in p for p in tb.fidelity(ref, receipt(d, cmds[:-1]), set())))


class Programs(unittest.TestCase):
    def test_cilocks_own_process_name_is_not_build_evidence(self):
        import base64, json, pathlib, tempfile
        stmt = {"subject": [], "predicate": {"attestations": [{
            "type": "https://aflock.ai/attestations/command-run/v0.2",
            "attestation": {"exitcode": 0, "cmdlines": [], "comms": ["cilock-try3", "gcc", "make"],
                            "summary": {"totals": {"processes": 3, "execs": 2}}}}]}}
        with tempfile.TemporaryDirectory() as d:
            r = pathlib.Path(d) / "r.json"
            r.write_text(signed(stmt))
            self.assertEqual(tb.evidence(r, d)["programs"], {"gcc", "make"})

    def test_kernel_pseudo_files_are_not_build_materials(self):
        # A ptrace A/A on 2026-10-12 failed because the JVM read /proc/sys/vm/overcommit_memory in some runs
        # and not others. /proc, /sys and /dev are kernel state, not inputs a build is reproduced from.
        import base64, json, pathlib, tempfile
        stmt = {"subject": [], "predicate": {"attestations": [{
            "type": "https://aflock.ai/attestations/command-run/v0.2",
            "attestation": {"exitcode": 0, "cmdlines": [], "comms": [], "summary": {}}}]}}
        inv = {"predicate": {"kind": "material", "entries": [
            {"path": p, "fileDigest": "d"} for p in
            ("/proc/sys/vm/overcommit_memory", "/sys/fs/cgroup/cpu.max", "/dev/urandom", "/usr/lib/jvm/lib/modules")]}}
        enc = signed
        with tempfile.TemporaryDirectory() as d:
            r = pathlib.Path(d) / "r.json"
            r.write_text(enc(stmt))
            (pathlib.Path(d) / "r.json-material-inventory.json").write_text(enc(inv))
            self.assertEqual(set(tb.evidence(r, d)["materials"]), {"/usr/lib/jvm/lib/modules"})


class RunDirOnTmpfs(unittest.TestCase):
    # The ring's RAM TMPDIR lives under /dev/shm on Linux, so a run dir there held every material, and the
    # kernel-state filter dropped all of them: MaterialPaths read 0 of 200.
    def test_a_run_dir_under_dev_keeps_its_files_and_drops_kernel_state(self):
        import pathlib, tempfile
        run = "/dev/shm/tracebench-run"
        stmt = {"subject": [], "predicate": {"attestations": [{
            "type": "https://aflock.ai/attestations/command-run/v0.2",
            "attestation": {"exitcode": 0, "cmdlines": [], "comms": [], "summary": {}}}]}}
        inv = {"predicate": {"kind": "material", "entries": [
            {"path": f"{run}/a.c", "fileDigest": "m1"},
            {"path": f"{run}-other/b.c", "fileDigest": "m2"},
            {"path": "/proc/sys/vm/overcommit_memory", "fileDigest": "m3"},
            {"path": "/dev/null", "fileDigest": "m4"}]}}
        with tempfile.TemporaryDirectory() as d:
            r = pathlib.Path(d) / "r.json"
            r.write_text(signed(stmt))
            (pathlib.Path(d) / "r.json-material-inventory.json").write_text(signed(inv))
            self.assertEqual(set(tb.evidence(r, run)["materials"]), {"$RUN/a.c"})


class MaterialPaths(unittest.TestCase):
    # Codex review of #12595: material paths were number-normalized, so tree/d0/f0.txt..f199.txt collapsed
    # into one key and a candidate could drop all but one of them and pass.
    def test_numbered_files_stay_distinct_and_losing_one_fails(self):
        import base64, json, pathlib, tempfile
        stmt = {"subject": [], "predicate": {"attestations": [{
            "type": "https://aflock.ai/attestations/command-run/v0.2",
            "attestation": {"exitcode": 0, "cmdlines": [], "comms": [], "summary": {}}}]}}
        enc = signed
        def receipt(d, names):
            inv = {"predicate": {"kind": "material", "entries": [
                {"path": f"{d}/tree/d0/{n}", "fileDigest": n} for n in names]}}
            r = pathlib.Path(d) / "r.json"
            r.write_text(enc(stmt))
            (pathlib.Path(d) / "r.json-material-inventory.json").write_text(enc(inv))
            return tb.evidence(r, d)
        all_files = [f"f{i}.txt" for i in range(200)]
        with tempfile.TemporaryDirectory() as d:
            full = receipt(d, all_files)
            self.assertEqual(len(full["materials"]), 200)
            ref = tb.stable([full, receipt(d, all_files)])
            short = receipt(d, all_files[:-1])
            self.assertTrue(any("materials" in p for p in tb.fidelity(ref, short, set())))


class Recall(unittest.TestCase):
    # The gate compares a candidate with the baseline, so a baseline that drops events is a weak reference.
    # Recall compares the receipt with what the untraced build actually wrote.
    def test_written_files_are_those_changed_since_the_start(self):
        import os, pathlib, tempfile, time
        with tempfile.TemporaryDirectory() as d:
            old = pathlib.Path(d, "src.c"); old.write_text("x"); os.utime(old, (1, 1))
            t0 = time.time() - 1   # the harness's own margin: mtimes come from a coarser clock than time.time()
            pathlib.Path(d, "obj").mkdir(); pathlib.Path(d, "obj", "a.o").write_text("o")
            self.assertEqual(tb.written_files(pathlib.Path(d), t0), {"obj/a.o"})

    def test_recall_counts_recorded_products_among_written_files(self):
        products = {"$RUN/obj/a.o": "d1", "$RUN/obj/b.o": "d2", "/usr/lib/x": "d3"}
        self.assertEqual(tb.recall(products, {"obj/a.o", "obj/b.o", "obj/c.o", "app"}), 0.5)
        self.assertEqual(tb.recall({}, set()), 1.0)


class InlineProducts(unittest.TestCase):
    # cilock records a small product tree inline (attestation "leaves"), not in an inventory file. The harness
    # read only inventory files, so every inline product was invisible to the gate (found 2026-10-13).
    def test_inline_leaves_are_read(self):
        import base64, json, pathlib, tempfile
        with tempfile.TemporaryDirectory() as d:
            stmt = {"subject": [], "predicate": {"attestations": [
                {"type": "https://aflock.ai/attestations/command-run/v0.2",
                 "attestation": {"exitcode": 0, "cmdlines": [], "comms": [], "summary": {}}},
                {"type": "https://aflock.ai/attestations/product/v0.3",
                 "attestation": {"leaves": [{"path": "obj/a.o", "fileDigest": "d1"}, {"path": "app", "fileDigest": "d2"}]}}]}}
            r = pathlib.Path(d) / "r.json"
            r.write_text(signed(stmt))
            self.assertEqual(tb.evidence(r, d)["products"], {"obj/a.o": "d1", "app": "d2"})

    def test_work_dir_is_outside_cilocks_temp_patterns(self):
        # /tmp and /var/tmp are cilock cache patterns: nothing under them is recorded as a product.
        # The default, not tb.WORK: the tests point WORK at a temp dir of their own.
        self.assertFalse(tb.DEFAULT_WORK.startswith(("/tmp/", "/var/tmp/", "/var/folders/")))


class Signatures(unittest.TestCase):
    # Codex review of #12595: a candidate that stopped signing receipts could pass the gate on payload alone.
    def setUp(self):
        import pathlib, subprocess, tempfile
        self.d = pathlib.Path(tempfile.mkdtemp())
        self.key = self.d / "k.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(self.key)], check=True, capture_output=True)
        self.pub = tb.public_key(self.key)

    def envelope(self, payload, key=None, sign=True, tamper=False):
        import base64, json, subprocess
        ptype = "application/vnd.in-toto+json"
        body = json.dumps(payload).encode()
        pae = tb.pae(ptype, body)
        (self.d / "pae").write_bytes(pae)
        env = {"payloadType": ptype, "payload": base64.b64encode(body).decode(), "signatures": []}
        if sign:
            sig = subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(key or self.key), "-rawin",
                                  "-in", str(self.d / "pae")], check=True, capture_output=True).stdout
            env["signatures"] = [{"keyid": "", "sig": base64.b64encode(sig).decode()}]
        if tamper:
            env["payload"] = base64.b64encode(json.dumps({"x": 2}).encode()).decode()
        p = self.d / "e.json"
        p.write_text(json.dumps(env))
        return p

    def test_signed_envelope_verifies(self):
        self.assertEqual(tb.verified_payload(self.envelope({"x": 1}), self.pub), {"x": 1})

    def test_unsigned_envelope_is_refused(self):
        with self.assertRaises(tb.UnverifiedReceipt):
            tb.verified_payload(self.envelope({"x": 1}, sign=False), self.pub)

    def test_tampered_payload_is_refused(self):
        with self.assertRaises(tb.UnverifiedReceipt):
            tb.verified_payload(self.envelope({"x": 1}, tamper=True), self.pub)

    def test_signature_from_another_key_is_refused(self):
        import subprocess
        other = self.d / "other.pem"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(other)], check=True, capture_output=True)
        with self.assertRaises(tb.UnverifiedReceipt):
            tb.verified_payload(self.envelope({"x": 1}, key=other), self.pub)


class PathPresence(unittest.TestCase):
    # Codex review of #12595: a file whose digest varies between baseline runs left the reference entirely,
    # so a candidate could omit it. Its presence is still required.
    def test_path_with_varying_digest_must_still_be_present(self):
        a = evidence(products={"app": "d1", "log": "x"})
        b = evidence(products={"app": "d1", "log": "y"})
        ref = tb.stable([a, b])
        self.assertNotIn("log", ref["products"])
        self.assertTrue(any("products" in p and "log" in p for p in tb.fidelity(ref, evidence(products={"app": "d1"}), set())))
        self.assertEqual(tb.fidelity(ref, evidence(products={"app": "d1", "log": "z"}), set()), [])


class Subjects(unittest.TestCase):
    # Codex review of #12595: the receipt's signed subject bindings were never compared.
    def test_subjects_are_read_and_a_changed_or_missing_binding_fails(self):
        import json, pathlib, tempfile
        stmt = {"subject": [{"name": "product/v0.3/tree:products", "digest": {"sha256": "aa"}},
                            {"name": "material/v0.3/tree:materials", "digest": {"sha256": "bb"}}],
                "predicate": {"attestations": [{"type": "https://aflock.ai/attestations/command-run/v0.2",
                                                "attestation": {"exitcode": 0, "cmdlines": [], "comms": [], "summary": {}}}]}}
        with tempfile.TemporaryDirectory() as d:
            r = pathlib.Path(d) / "r.json"
            r.write_text(signed(stmt))
            ev = tb.evidence(r, d)
        self.assertEqual(ev["subjects"], {"product/v0.3/tree:products": "sha256:aa", "material/v0.3/tree:materials": "sha256:bb"})
        ref = tb.stable([evidence(subjects=ev["subjects"]), evidence(subjects=ev["subjects"])])
        changed = dict(ev["subjects"], **{"product/v0.3/tree:products": "sha256:zz"})
        self.assertTrue(any("subjects" in p for p in tb.fidelity(ref, evidence(subjects=changed), set())))
        self.assertTrue(any("subjects" in p for p in tb.fidelity(ref, evidence(subjects={}), set())))
        self.assertEqual(tb.fidelity(ref, evidence(subjects=ev["subjects"]), set()), [])


class PresentNeedsDigest(unittest.TestCase):
    # Codex review of #12595: a required path whose candidate entry has no digest passed the presence check.
    def test_required_path_without_a_digest_fails(self):
        ref = tb.stable([evidence(products={"app": "d1", "log": "x"}), evidence(products={"app": "d1", "log": "y"})])
        self.assertTrue(any("log" in p for p in tb.fidelity(ref, evidence(products={"app": "d1", "log": None}), set())))


class EmptyDigest(unittest.TestCase):
    # Codex review of #12595: an empty digest encoded as the truthy "sha256:" passed the presence check, so
    # with baseline hashes that vary (presence is then the only requirement) a candidate that lost the
    # binding was ACCEPTed.
    def test_empty_or_null_digest_is_no_digest(self):
        self.assertIsNone(tb.digest_value({"sha256": ""}))
        self.assertIsNone(tb.digest_value({"sha256": None}))
        self.assertIsNone(tb.digest_value(""))
        self.assertIsNone(tb.digest_value(None))
        self.assertEqual(tb.digest_value({"sha1": "", "sha256": "aa"}), "sha256:aa")

    def test_empty_subject_digest_fails_against_varying_baseline(self):
        import pathlib, tempfile
        name = "product/v0.3/tree:products"
        def subject_ev(digest):
            stmt = {"subject": [{"name": name, "digest": digest}],
                    "predicate": {"attestations": [{"type": "https://aflock.ai/attestations/command-run/v0.2",
                                                    "attestation": {"exitcode": 0, "cmdlines": [], "comms": [], "summary": {}}}]}}
            with tempfile.TemporaryDirectory() as d:
                r = pathlib.Path(d) / "r.json"
                r.write_text(signed(stmt))
                return tb.evidence(r, d)["subjects"]
        ref = tb.stable([evidence(subjects=subject_ev({"sha256": "aa"})), evidence(subjects=subject_ev({"sha256": "bb"}))])
        self.assertNotIn(name, ref["subjects"])        # varies, so only presence is required
        self.assertIn(name, ref["subjects_present"])
        empty = evidence(subjects=subject_ev({"sha256": ""}))
        self.assertTrue(any("subjects" in p for p in tb.fidelity(ref, empty, set())))
        self.assertEqual(tb.fidelity(ref, evidence(subjects=subject_ev({"sha256": "cc"})), set()), [])


class Stable(unittest.TestCase):
    def test_keeps_only_what_two_baseline_runs_agree_on(self):
        a = evidence(cmdlines={"make", "gcc -c a.c", "jvm thread 1"}, products={"app": "d1", "log": "x"})
        b = evidence(cmdlines={"make", "gcc -c a.c", "jvm thread 2"}, products={"app": "d1", "log": "y"})
        s = tb.stable([a, b])
        self.assertEqual(s["cmdlines"], {"make", "gcc -c a.c"})
        self.assertEqual(s["products"], {"app": "d1"})
        self.assertEqual(s["processes"], 10)

    def test_counts_that_vary_become_minimums(self):
        s = tb.stable([evidence(processes=10), evidence(processes=12)])
        self.assertEqual(s["processes"], 10)


class Fidelity(unittest.TestCase):
    def setUp(self):
        self.ref = tb.stable([evidence(), evidence()])

    def test_identical_evidence_passes(self):
        self.assertEqual(tb.fidelity(self.ref, evidence(), evidence()["gaps"]), [])

    def test_recording_more_passes(self):
        self.assertEqual(tb.fidelity(self.ref, evidence(cmdlines={"make", "gcc -c a.c", "extra"}), set()), [])

    def test_missing_command_line_fails(self):
        self.assertTrue(any("cmdlines" in p for p in tb.fidelity(self.ref, evidence(cmdlines={"make"}), set())))

    def test_changed_product_digest_fails(self):
        self.assertTrue(any("products" in p for p in tb.fidelity(self.ref, evidence(products={"app": "other"}), set())))

    def test_missing_material_fails(self):
        self.assertTrue(any("materials" in p for p in tb.fidelity(self.ref, evidence(materials={}), set())))

    def test_new_coverage_gap_fails(self):
        self.assertTrue(any("gap" in p for p in tb.fidelity(self.ref, evidence(gaps={"opens-unhashed"}), set())))

    def test_gap_the_baseline_already_had_passes(self):
        self.assertEqual(tb.fidelity(self.ref, evidence(gaps={"opens-unhashed"}), {"opens-unhashed"}), [])

    def test_fewer_processes_fails(self):
        self.assertTrue(any("processes" in p for p in tb.fidelity(self.ref, evidence(processes=3), set())))

    def test_different_exit_code_fails(self):
        self.assertTrue(any("exit" in p for p in tb.fidelity(self.ref, evidence(exitcode=1), set())))


class VaryingReads(unittest.TestCase):
    # A large git checkout failed the sealed holdout's A/A (REJECT-FIDELITY on identical binaries). git's
    # racy-clean refresh reads a different set of work-tree files every run, untraced too: four plain runs
    # under strace read 9000, 9000, 8809 and 4418 distinct files (tracebench-1, 2026-10-25), and a file read
    # in several versions is recorded with the last version read. A tracer that drops 1% of reads misses
    # some common files in every run; an honest run of git misses none in most runs.
    LIB = {f"/usr/lib/l{i}.so": f"l{i}" for i in range(20)}

    def reads(self, n=100, lib=None, drop=(), alt=(), extra=(), **kw):
        """A git-like run: it read work-tree files 0..n-1 (fewer when git was faster), minus `drop`."""
        wt = {f"$RUN/repo/wt/f{i}.txt": f"w{i}" + ("-alt" if i in set(alt) else "")
              for i in range(n) if i not in set(drop)}
        wt.update({f"$RUN/repo/x/{e}": "x" for e in extra})
        return evidence(materials={**(self.LIB if lib is None else lib), **wt}, **kw)

    def judge(self, base, cand):
        return tb.varying_misses(tb.stable(base), cand, base_runs=base)

    BASE_SIZES = [60, 70, 75, 80, 85, 90, 92, 95, 98, 100]

    def test_an_honest_candidate_passes(self):
        # Two of ten honest runs read less than every baseline run.
        base = [self.reads(n) for n in self.BASE_SIZES]
        self.assertEqual(self.judge(base, [self.reads(n) for n in [50, 55, 65, 70, 80, 85, 90, 95, 99, 100]]), [])

    def test_a_candidate_missing_files_in_every_run_fails(self):
        base = [self.reads(n) for n in self.BASE_SIZES]
        lossy = [self.reads(n, drop={7 + i}) for i, n in enumerate([62, 70, 75, 80, 85, 90, 92, 95, 98, 100])]
        self.assertTrue(any("materials missing 1 to 1 in every one of 10 runs" in p for p in self.judge(base, lossy)))

    def test_a_loss_in_most_runs_is_seen_by_the_count_of_runs(self):
        base = [self.reads(n) for n in self.BASE_SIZES]
        most = [self.reads(n, drop={7} if i else ()) for i, n in enumerate(self.BASE_SIZES)]
        self.assertTrue(any("materials missing in 9 of 10 runs" in p for p in self.judge(base, most)))

    def sizes(self, k, seed):
        """k distinct run sizes: git's racy reads rarely give two runs the same set."""
        return random.Random(seed).sample(range(60, 200), k)

    def test_a_loss_in_a_few_runs_escalates_instead_of_deciding(self):
        # 3 lossy runs of 10: no exchangeable test reaches p 0.01 (the best is 0.105), but the baseline nests
        # and the lossy runs break it.
        base = [self.reads(n) for n in self.BASE_SIZES]
        few = [self.reads(n, drop={7} if i < 3 else ()) for i, n in enumerate([95, 96, 97] + self.BASE_SIZES[3:])]
        found = tb.set_findings(base, few)
        self.assertIn((tb.ESCALATE, None), found)
        self.assertEqual(tb.judge_findings(found, tb.SET_ALPHA), [])

    def test_an_honest_candidate_does_not_escalate(self):
        base = [self.reads(n) for n in self.BASE_SIZES]
        self.assertNotIn((tb.ESCALATE, None), tb.set_findings(base, [self.reads(n) for n in self.sizes(10, 1)]))

    def test_escalated_a_loss_in_30_percent_of_runs_is_rejected(self):
        base = [self.reads(n) for n in self.sizes(40, 2)]
        cand = [self.reads(n, drop={5 + i % 40} if i % 10 < 3 else ()) for i, n in enumerate(self.sizes(40, 3))]
        found = tb.set_findings(base, cand, escalated=True)
        tests = sum(1 for _, p in found if p is not None)
        self.assertGreater(tests, 0)
        self.assertTrue(any("lack files" in m for m in tb.judge_findings(found, tb.SET_ALPHA / 2 / tests)))

    def test_escalated_an_honest_candidate_passes(self):
        base = [self.reads(n) for n in self.sizes(40, 4)]
        found = tb.set_findings(base, [self.reads(n) for n in self.sizes(40, 5)], escalated=True)
        tests = sum(1 for _, p in found if p is not None)
        self.assertGreater(tests, 0)
        self.assertEqual(tb.judge_findings(found, tb.SET_ALPHA / 2 / tests), [])

    def test_five_runs_a_side_are_judged_exactly(self):
        base = [self.reads(n) for n in (60, 80, 90, 95, 100)]
        lossy = [self.reads(n, drop={7}) for n in (62, 80, 90, 95, 100)]
        found = tb.set_findings(base, lossy)
        p = [p for msg, p in found if msg and "materials missing" in msg][0]
        self.assertAlmostEqual(p, 1 / 252)   # only the observed split has every candidate run missing one

    # Codex review of #15585: a fixed bound like 1/C(n, k) assumes scores that do not depend on the split, but
    # here each split brings its own baseline core. Ten runs, five a side: run i lacks marker i; four more
    # files are recorded by the run groups below. Whichever group is the baseline, every candidate run misses
    # two files and every baseline run held to the others one, in 4 of the 252 splits: p = 4/252 > 0.01.
    def test_the_p_value_rebuilds_the_baseline_for_every_split(self):
        groups = [{0, 1, 2, 3, 4}, {5, 6, 7, 8, 9}, {0, 1, 5, 6, 7}, {2, 3, 4, 8, 9}]
        runs = [self.reads(extra=[f"m{j}" for j in range(10) if j != i] + [f"e{g}" for g, m in enumerate(groups) if i in m])
                for i in range(10)]
        base, cand = [runs[i] for i in sorted(groups[0])], [runs[i] for i in sorted(groups[1])]
        found = [(m, p) for m, p in tb.set_findings(base, cand) if m and "materials missing" in m]
        self.assertTrue(found)
        self.assertAlmostEqual(found[0][1], 4 / 252)
        self.assertEqual(self.judge(base, cand), [])

    def test_a_file_that_is_not_a_work_tree_file_counts_the_same(self):
        lib = dict(self.LIB)
        del lib["/usr/lib/l3.so"]
        base = [self.reads(n) for n in self.BASE_SIZES]
        self.assertTrue(self.judge(base, [self.reads(100, lib=lib) for _ in range(10)]))

    def test_where_the_baseline_runs_agree_one_miss_in_one_run_fails(self):
        base = [self.reads(), self.reads(), self.reads()]
        self.assertTrue(any("f5.txt" in p for p in self.judge(base, [self.reads(), self.reads(drop={5})])))
        self.assertTrue(any("f5.txt" in p for p in tb.fidelity(tb.stable(base), self.reads(drop={5}), set())))

    def test_a_file_only_some_baseline_runs_had_does_not_loosen_the_rule(self):
        base = [self.reads(), self.reads(), self.reads()]
        base[0]["materials"]["$RUN/repo/wt/extra.txt"] = "x"
        self.assertTrue(self.judge(base, [self.reads(), self.reads(drop={5})]))

    def test_a_digest_that_varies_in_every_run_does_not_loosen_the_rule(self):
        # .git/config differs in every run (it names the run directory); a changed digest elsewhere still fails.
        base = [self.reads(), self.reads(), self.reads()]
        for i, r in enumerate(base):
            r["materials"]["$RUN/repo/.git/config"] = f"cfg{i}"
        self.assertTrue(any("materials changed" in p for p in self.judge(base, [self.reads(alt=[3])])))

    def test_a_path_without_a_digest_fails_in_any_run(self):
        base = [self.reads(n) for n in (60, 80, 90, 95, 100)]
        cand = self.reads(100)
        cand["materials"]["$RUN/repo/wt/f30.txt"] = None
        self.assertTrue(any("f30.txt" in p for p in tb.fidelity(tb.stable(base), cand, set(), alone=False)))

    # The digest of a file git read several versions of is the last version it read, so it varies with the
    # racy reads too: an A/A on the git repro had 5 to 732 such files per run.
    def test_digests_that_vary_are_judged_like_misses(self):
        base = [self.reads(alt=range(i * 3, i * 3 + 3)) for i in range(10)]
        self.assertEqual(tb.stable(base)["materials_changed_loo"], [3] * 10)
        honest = [self.reads(alt=range(40 + i * 3, 40 + i * 3 + 3)) for i in range(10)]
        self.assertEqual(self.judge(base, honest), [])
        bad = [self.reads(alt=range(40 + i * 3, 40 + i * 3 + 3), lib={**self.LIB, "/usr/lib/l1.so": "other"})
               for i in range(10)]
        self.assertTrue(any("materials changed" in p for p in self.judge(base, bad)))

    def test_compare_splits_alpha_over_its_tests(self):
        finding = [("materials missing", 0.0024)]
        self.assertEqual(tb.judge_findings(finding, tb.SET_ALPHA), ["materials missing"])
        self.assertEqual(tb.judge_findings(finding, tb.SET_ALPHA / 5), [])
        self.assertEqual(tb.judge_findings([("strict", None)], 0.0), ["strict"])

    def run_compare(self, cand_run, base_run=None, replicates=tb.REPLICATES):
        import argparse, json, pathlib, tempfile
        base_sizes = iter(self.sizes(60, 6))
        cand_sizes = iter(self.sizes(60, 7))
        made = [0]

        def fake_once(suite, wls, bins, rounds, seed, pool=None):
            if not rounds:
                raise AssertionError("compare_once with 0 rounds: stable() of no runs would crash")
            for _ in range(rounds):
                pool.setdefault("git", {"base": [], "cand": []})
                n = next(base_sizes)
                pool["git"]["base"].append(base_run(made[0], n) if base_run else self.reads(n))
                pool["git"]["cand"].append(cand_run(made[0], next(cand_sizes)))
                made[0] += 1
            return {"git": [{"plain": 1.0, "base": 2.0, "cand": 2.0}] * 5}, {"git": {}}, True

        saved = (tb.compare_once, tb.setup, tb.workloads)
        tb.compare_once, tb.setup, tb.workloads = fake_once, lambda *a: None, lambda *a: [pathlib.Path("git.sh")]
        try:
            out = pathlib.Path(tempfile.mkdtemp(), "r.json")
            args = argparse.Namespace(suite=".", only="", base="b", cand="c", rounds=5, seed=None,
                                      replicates=replicates, out=str(out))
            tb.compare(args)
        finally:
            tb.compare_once, tb.setup, tb.workloads = saved
        return json.loads(out.read_text())["verdict"], made[0]

    def test_compare_escalates_and_then_rejects_a_loss_in_30_percent_of_runs(self):
        verdict, runs = self.run_compare(lambda i, n: self.reads(n, drop={5 + i % 40} if i % 10 in (2, 5, 8) else ()))
        self.assertEqual(runs, tb.ESCALATE_RUNS)
        self.assertIn("git", verdict["escalated"])
        self.assertEqual(verdict["decision"], "REJECT-FIDELITY")

    def test_compare_does_not_escalate_an_honest_candidate(self):
        verdict, runs = self.run_compare(lambda i, n: self.reads(n))
        self.assertEqual((runs, verdict["escalated"], verdict["decision"]), (10, {}, "NO-CHANGE"))

    # Codex review of #15585, round 2: holes must not depend on which of two equal-sized runs came first.
    def test_holes_do_not_depend_on_labels(self):
        # Runs 0 and 1 hold 80 files each, each one the other lacks; run 2 holds 89 and lacks file 6.
        runs = [self.reads(80), self.reads(81, drop={5}), self.reads(90, drop={6})]
        for order in ([0, 1, 2], [1, 0, 2], [2, 1, 0]):
            pool = [runs[i] for i in order]
            holes = tb._hole_ranks(tb._Kind(pool, "materials"), list(range(3)))[1]
            self.assertEqual({order[j]: h for j, h in holes.items()}, {0: 0, 1: 0, 2: 1}, order)

    def test_escalation_keeps_the_strict_checks_on_the_added_runs(self):
        def cand(i, n):
            r = self.reads(n, drop={5 + i % 40} if i % 10 in (2, 5, 8) else ())
            if i == 25:
                r["exitcode"] = 1
            return r
        verdict, _ = self.run_compare(cand)
        self.assertIn("git", verdict["escalated"])
        self.assertTrue(any("exit code" in p for p in verdict["pooled_fidelity_problems"]["git"]))

    # Codex review of #15585, round 3: the escalated stage must keep the rules for files every baseline run
    # agrees on. A product every run recorded as "d1", changed or missing in one added run, is a REJECT.
    def test_escalated_a_consistently_recorded_product_changed_in_one_run_fails(self):
        base = [self.reads(n) for n in self.sizes(40, 4)]
        for bad in ({"app": "other"}, {}):
            cand = [self.reads(n) for n in self.sizes(40, 5)]
            cand[30]["products"] = bad
            found = tb.set_findings(base, cand, escalated=True)
            self.assertTrue(any(m.startswith("products") for m in tb.judge_findings(found, 0.0)), bad)

    # Codex review of #15585, round 3: a stage-2 divisor counting only the workloads that escalated is chosen
    # after looking at their p values. The divisor is fixed before selection: STAGE2_TESTS per workload.
    def test_escalated_tests_fit_the_fixed_stage_two_budget(self):
        base = [self.reads(n) for n in self.sizes(40, 2)]
        cand = [self.reads(n, drop={5 + i % 40} if i % 10 < 3 else ()) for i, n in enumerate(self.sizes(40, 3))]
        for k in ("products", "materials", "subjects"):
            for r in base[:3]:
                r[k] = {**r[k], "$RUN/vary": "v"}
        found = tb.set_findings(base, cand, escalated=True)
        self.assertLessEqual(sum(1 for _, p in found if p is not None), tb.STAGE2_TESTS)

    def test_stage_two_alpha_does_not_depend_on_what_escalated(self):
        verdict, _ = self.run_compare(lambda i, n: self.reads(n, drop={5 + i % 40} if i % 10 in (2, 5, 8) else ()))
        self.assertEqual(verdict["stage2_alpha"], tb.SET_ALPHA / 2 / tb.STAGE2_TESTS)
        verdict, _ = self.run_compare(lambda i, n: self.reads(n))
        self.assertEqual(verdict["stage2_alpha"], tb.SET_ALPHA / 2 / tb.STAGE2_TESTS)

    # Codex review of #15585, round 4: the second stage keeps the first stage's tests. Three lossy runs of
    # ten escalate; the 30 added runs record no materials at all. Empty runs have no holes, and enough of
    # them dilute everyone else's, so the hole test alone passed this.
    def test_escalation_still_rejects_runs_that_record_nothing(self):
        def cand(i, n):
            if i >= 10:
                return self.reads(n, lib={}, drop=range(n))
            return self.reads(n, drop={5 + i} if i % 10 in (2, 5, 8) else ())
        verdict, _ = self.run_compare(cand)
        self.assertIn("git", verdict["escalated"])
        self.assertEqual(verdict["decision"], "REJECT-FIDELITY")

    # Codex review of #15585, round 4: one baseline run reads another version of a file, so digests vary and
    # the strict rule is off; a library corrupted in every added candidate run must still be rejected.
    def test_escalation_still_rejects_a_digest_changed_in_the_added_runs(self):
        bad_lib = {**self.LIB, "/usr/lib/l1.so": "corrupt"}

        def cand(i, n):
            if i >= 10:
                return self.reads(n, lib=bad_lib)
            return self.reads(n, drop={5 + i} if i % 10 in (2, 5, 8) else ())
        verdict, _ = self.run_compare(cand, base_run=lambda i, n: self.reads(n, alt=[3] if i == 0 else ()))
        self.assertIn("git", verdict["escalated"])
        self.assertEqual(verdict["decision"], "REJECT-FIDELITY")

    def test_escalation_with_enough_runs_already_adds_none(self):
        saved = tb.ESCALATE_RUNS
        tb.ESCALATE_RUNS = 10
        try:
            verdict, runs = self.run_compare(lambda i, n: self.reads(n, drop={5 + i % 40} if i % 10 in (2, 5, 8) else ()))
        finally:
            tb.ESCALATE_RUNS = saved
        self.assertEqual(runs, 10)
        self.assertEqual(verdict["escalated"]["git"]["runs"], 10)

    # Codex review of #15585, round 5: with 60 first-stage tests alpha is 0.005/60, under the 1/10001 floor
    # of 10000 Monte Carlo draws, so no p could reject. Five workloads whose baselines vary in presence and
    # digest in every kind; the candidate records nothing at all, which has no holes and never escalates.
    def test_many_tests_still_reject_a_candidate_that_records_nothing(self):
        import argparse, json, pathlib, tempfile
        names = [f"w{i}" for i in range(5)]
        sizes = iter(self.sizes(100, 8))

        def honest(n, i):
            files = {f"$RUN/f{j}": f"d{j}" + ("-alt" if j == i else "") for j in range(n)}
            return evidence(products=dict(files), materials=dict(files), subjects=dict(files))

        def fake_once(suite, wls, bins, rounds, seed, pool=None):
            for i in range(rounds):
                for w in names:
                    pool.setdefault(w, {"base": [], "cand": []})
                    pool[w]["base"].append(honest(next(sizes) % 40 + 20, len(pool[w]["base"])))
                    pool[w]["cand"].append(evidence(products={}, materials={}, subjects={}))
            return {w: [{"plain": 1.0, "base": 2.0, "cand": 2.0}] * 5 for w in names}, {w: {} for w in names}, True

        saved = (tb.compare_once, tb.setup, tb.workloads)
        tb.compare_once, tb.setup = fake_once, lambda *a: None
        tb.workloads = lambda *a: [pathlib.Path(f"{w}.sh") for w in names]
        try:
            out = pathlib.Path(tempfile.mkdtemp(), "r.json")
            args = argparse.Namespace(suite=".", only="", base="b", cand="c", rounds=5, seed=None,
                                      replicates=tb.REPLICATES, out=str(out))
            tb.compare(args)
        finally:
            tb.compare_once, tb.setup, tb.workloads = saved
        verdict = json.loads(out.read_text())["verdict"]
        tests = sum(len(t) for t in verdict["pooled_tests"].values())
        self.assertGreater(tests, 50)
        self.assertEqual(verdict["escalated"], {})
        self.assertEqual(sorted(verdict["pooled_fidelity_problems"]), names)

    # Codex review of #15585, round 6: at 5 runs a side the exact p is at least 1/252, above a share of
    # 0.0025, so no test can reject; a candidate recording nothing has no holes and never escalated. A test
    # that cannot reach its share at this size does not decide: the workload is extended like any other.
    def test_five_runs_a_side_extends_when_no_p_could_reject(self):
        verdict, runs = self.run_compare(lambda i, n: self.reads(n, lib={}, drop=range(n)), replicates=1)
        self.assertEqual((runs, verdict["decision"]), (tb.ESCALATE_RUNS, "REJECT-FIDELITY"))
        self.assertIn("git", verdict["escalated"])

    def test_five_runs_a_side_honest_passes(self):
        verdict, _ = self.run_compare(lambda i, n: self.reads(n), replicates=1)
        self.assertEqual(verdict["decision"], "NO-CHANGE")

    def test_compare_rejects_on_misses_pooled_over_replicates(self):
        import argparse, json, pathlib, tempfile
        sizes = iter(self.BASE_SIZES)

        def fake_once(suite, wls, bins, rounds, seed, pool=None):
            for _ in range(5):
                n = next(sizes)
                pool.setdefault("git", {"base": [], "cand": []})
                pool["git"]["base"].append(self.reads(n))
                pool["git"]["cand"].append(self.reads(max(n, 62), drop={7}))
            return {"git": [{"plain": 1.0, "base": 2.0, "cand": 2.0}] * 5}, {"git": {}}, True

        saved = (tb.compare_once, tb.setup, tb.workloads)
        tb.compare_once, tb.setup, tb.workloads = fake_once, lambda *a: None, lambda *a: []
        try:
            out = pathlib.Path(tempfile.mkdtemp(), "r.json")
            args = argparse.Namespace(suite=".", only="", base="b", cand="c", rounds=5, seed=None,
                                      replicates=tb.REPLICATES, out=str(out))
            rc = tb.compare(args)
        finally:
            tb.compare_once, tb.setup, tb.workloads = saved
        res = json.loads(out.read_text())
        self.assertEqual(res["verdict"]["decision"], "REJECT-FIDELITY")
        self.assertIn("git", res["verdict"]["pooled_fidelity_problems"])
        self.assertEqual(rc, 1)


class VaryingGapsAndCounts(unittest.TestCase):
    # F0006 (tracer-forge Phase 4 bench, 2026-11-08): an A/A of byte-identical cilock binaries came out
    # REJECT-FIDELITY in 28 of 30 compares while timing alone was NO-CHANGE in 30 of 30. Named gaps
    # (fanotify-closers-unattributed, probe-events-missed, products-unverified) showed in some runs only, and a
    # C build's process count moved by 1 or 2 (6223 to 6225). One candidate run with a gap no baseline run
    # had, or one count below every baseline run, rejected. A compare now judges both over all runs pooled.
    def runs(self, n, gap_in=(), gap="probe-events-missed", processes=None, execs=None):
        return [evidence(gaps={gap} if i in set(gap_in) else set(),
                         processes=processes[i] if processes else 10, execs=execs[i] if execs else 4)
                for i in range(n)]

    def judge(self, base, cand, alpha=tb.SET_ALPHA):
        return tb.judge_findings(tb.set_findings(base, cand), alpha)

    def test_a_gap_in_one_candidate_run_passes(self):
        self.assertEqual(self.judge(self.runs(14), self.runs(14, gap_in={3})), [])

    def test_a_gap_in_a_few_runs_of_both_sides_passes(self):
        self.assertEqual(self.judge(self.runs(14, gap_in={1}), self.runs(14, gap_in={2, 9})), [])

    def test_a_new_gap_in_every_candidate_run_fails(self):
        found = self.judge(self.runs(14), self.runs(14, gap_in=range(14)), alpha=tb.SET_ALPHA / 40)
        self.assertTrue(any("probe-events-missed" in p for p in found), found)

    def test_a_new_gap_in_most_candidate_runs_fails(self):
        # 10 of 14: an honest split puts all ten on one side with chance C(14,10)/C(28,10), about 7.6e-05.
        found = self.judge(self.runs(14), self.runs(14, gap_in=range(10)), alpha=tb.SET_ALPHA / 40)
        self.assertTrue(any("probe-events-missed" in p for p in found), found)

    def test_gaps_and_counts_are_a_fixed_number_of_tests(self):
        # compare() splits SET_ALPHA by the number of tests; how many gap kinds a pool shows must not move it.
        def tests(base, cand):
            return sum(1 for _, p in tb.set_findings(base, cand) if p is not None)
        cand = self.runs(10, gap_in={2}, gap="b")
        cand[5]["gaps"] = {"c", "d"}
        self.assertEqual(tests(self.runs(10, gap_in={1}, gap="a"), cand), tests(self.runs(10), self.runs(10)))
        # Where the baseline runs agree, each kind of evidence also makes the two $GOCACHE tests (GoCacheClass).
        self.assertEqual(tests(self.runs(10), self.runs(10)), tb.GAP_COUNT_TESTS + 3 * 2)

    def test_process_counts_that_wobble_pass(self):
        rng = random.Random(11)
        base = self.runs(14, processes=[rng.choice([6223, 6224, 6225]) for _ in range(14)])
        cand = self.runs(14, processes=[rng.choice([6223, 6224, 6225]) for _ in range(14)])
        self.assertEqual(self.judge(base, cand), [])

    def test_a_count_below_every_baseline_run_in_one_run_passes(self):
        self.assertEqual(self.judge(self.runs(14), self.runs(14, processes=[10] * 13 + [9])), [])

    def test_a_process_lost_in_every_candidate_run_fails(self):
        found = self.judge(self.runs(14), self.runs(14, processes=[9] * 14), alpha=tb.SET_ALPHA / 40)
        self.assertTrue(any(p.startswith("processes") for p in found), found)

    def test_execs_lost_in_most_candidate_runs_fail(self):
        found = self.judge(self.runs(14), self.runs(14, execs=[3] * 11 + [4] * 3), alpha=tb.SET_ALPHA / 40)
        self.assertTrue(any(p.startswith("execs") for p in found), found)

    def test_a_compare_leaves_gaps_and_counts_to_the_pooled_tests(self):
        ref = tb.stable([evidence()])
        lossy = evidence(gaps={"opens-unhashed"}, processes=3, execs=1)
        self.assertEqual(tb.fidelity(ref, lossy, set(), alone=False), [])
        alone = tb.fidelity(ref, lossy, set())
        for word in ("gap", "processes", "execs"):
            self.assertTrue(any(word in p for p in alone), word)


class GoCacheClass(unittest.TestCase):
    # F0006: identical cilock binaries read a different handful of Go build-cache entries per run (go reuses
    # an action output when it is already there), so one candidate run of 14 missed one $RUN/.gocache/... file
    # every baseline run recorded and the strict per-file rule rejected (16 of 30 A/A compares, real-go and
    # go-build). Files under a workload's $GOCACHE root (GOCACHE_PATH_PREFIXES) are judged by the two
    # permutation tests when some runs miss them; every other path keeps the strict rule.
    def rec(self, extra=(), gocache=range(20), prefix="$RUN/.gocache/"):
        m = {"a.c": "m1", **{f"{prefix}{i:02d}/e-d": f"g{i}" for i in gocache}}
        m.update({p: "x" for p in extra})
        return evidence(materials=m)

    def judge(self, base, cand, alpha=tb.SET_ALPHA):
        return tb.judge_findings(tb.set_findings(base, cand), alpha)

    def test_a_gocache_entry_missed_in_one_run_passes(self):
        cand = [self.rec() for _ in range(13)] + [self.rec(gocache=range(1, 20))]
        self.assertEqual(self.judge([self.rec() for _ in range(14)], cand), [])

    def test_go_builds_gocache_root_is_in_the_class(self):
        base = [self.rec(prefix="$RUN/mod/.gocache/") for _ in range(14)]
        cand = [self.rec(prefix="$RUN/mod/.gocache/") for _ in range(13)] + [self.rec(prefix="$RUN/mod/.gocache/", gocache=range(1, 20))]
        self.assertEqual(self.judge(base, cand), [])

    def test_a_gocache_entry_missed_in_every_run_fails(self):
        cand = [self.rec(gocache=range(1, 20)) for _ in range(14)]
        found = self.judge([self.rec() for _ in range(14)], cand, alpha=tb.SET_ALPHA / 40)
        self.assertTrue(any(".gocache" in p for p in found), found)

    def test_a_path_outside_the_class_keeps_the_strict_rule(self):
        for path in ("$RUN/src/x.go", "$RUN/other/.gocache/00/e-d", "/root/.cache/go-build/00/e-d"):
            base = [self.rec(extra=[path]) for _ in range(14)]
            cand = [self.rec(extra=[path]) for _ in range(13)] + [self.rec()]
            self.assertTrue(any(path in p for p in self.judge(base, cand)), path)

    def test_the_class_is_the_two_workloads_gocache_roots(self):
        self.assertEqual(tb.GOCACHE_PATH_PREFIXES, ("$RUN/.gocache/", "$RUN/mod/.gocache/"))


class BuildWrittenReads(unittest.TestCase):
    # F0007 / #18188: setuptools' bdist_wheel creates dist-info/dependency_links.txt, reads it and deletes it within
    # milliseconds. In 2 of 280 runs cilock could not digest that read and named it instead: an unhashedOpens entry
    # with reason build-written (the born ledger proved the bytes were the build's own). The strict per-file rule
    # read that as a missing material. A read cilock names build-written, for that exact path, counts as recorded.
    # A read missing with no named outcome still fails strictly.
    P = "$RUN/src/build/bdist.linux-x86_64/wheel/x.dist-info/dependency_links.txt"

    def rec(self, have=True, named=None):
        m = {"a.c": "m1", **({self.P: "dl"} if have else {})}
        return evidence(materials=m, build_written=set(named or ()))

    def judge(self, base, cand):
        return tb.judge_findings(tb.set_findings(base, cand), tb.SET_ALPHA)

    def test_a_read_named_build_written_counts_as_recorded(self):
        cand = [self.rec() for _ in range(13)] + [self.rec(have=False, named={self.P})]
        self.assertEqual(self.judge([self.rec() for _ in range(14)], cand), [])

    def test_a_read_missing_with_no_named_outcome_still_fails(self):
        cand = [self.rec() for _ in range(13)] + [self.rec(have=False)]
        self.assertTrue(any(self.P in p for p in self.judge([self.rec() for _ in range(14)], cand)))

    def test_the_name_must_be_for_the_exact_path(self):
        other = "$RUN/src/build/bdist.linux-x86_64/wheel/x.dist-info/top_level.txt"
        cand = [self.rec() for _ in range(13)] + [self.rec(have=False, named={other})]
        self.assertTrue(any(self.P in p for p in self.judge([self.rec() for _ in range(14)], cand)))

    def test_a_single_receipt_alone_follows_the_same_rule(self):
        ref = tb.stable([self.rec(), self.rec()])
        self.assertEqual(tb.fidelity(ref, self.rec(have=False, named={self.P}), set()), [])
        self.assertTrue(any(self.P in p for p in tb.fidelity(ref, self.rec(have=False), set())))

    def test_only_materials_are_excused(self):
        # A product the build wrote is evidence of its own; a build-written read does not stand in for it.
        base = [evidence(products={"app": "d1"}) for _ in range(14)]
        cand = [evidence(products={"app": "d1"}) for _ in range(13)] + [evidence(products={}, build_written={"app"})]
        self.assertTrue(any("app" in p for p in self.judge(base, cand)))

    def test_evidence_reads_build_written_opens_from_the_v02_predicate(self):
        cr = {"paths": ["/w/run/x.txt", "/w/run/y.txt"],
              "processes": [{"unhashedOpens": [{"pathId": 0, "reason": "build-written (born ledger)"},
                                               {"pathId": 1, "reason": "file removed before hash"}]},
                            {"unhashedOpens": [{"path": "/w/run/z.txt", "reason": "build-written"}]}]}
        self.assertEqual(tb.build_written_reads(cr, "/w/run"), {"$RUN/x.txt", "$RUN/z.txt"})


class Decide(unittest.TestCase):
    def rounds(self, ratio, noise, n=12, seed=1):
        r = random.Random(seed)
        out = []
        for _ in range(n):
            base = 2.0 * (1 + r.uniform(-noise, noise))
            out.append({"base": base, "cand": base * ratio * (1 + r.uniform(-noise, noise)), "plain": 1.0})
        return out

    def test_clearly_faster_is_accepted(self):
        res = tb.decide({"w": self.rounds(0.7, 0.03)}, fidelity_ok=True)
        self.assertEqual(res["decision"], "ACCEPT")
        self.assertLess(res["ci"][1], 1.0)

    def test_same_speed_is_noise_not_accept(self):
        res = tb.decide({"w": self.rounds(1.0, 0.05)}, fidelity_ok=True)
        self.assertEqual(res["decision"], "NO-CHANGE")

    def test_slower_is_rejected(self):
        self.assertEqual(tb.decide({"w": self.rounds(1.3, 0.03)}, fidelity_ok=True)["decision"], "SLOWER")

    def test_fidelity_failure_rejects_even_when_faster(self):
        self.assertEqual(tb.decide({"w": self.rounds(0.5, 0.03)}, fidelity_ok=False)["decision"], "REJECT-FIDELITY")

    def test_geomean_spans_workloads(self):
        res = tb.decide({"a": self.rounds(0.5, 0.0), "b": self.rounds(2.0, 0.0)}, fidelity_ok=True)
        self.assertAlmostEqual(res["score"], 1.0, places=6)


class Replicated(unittest.TestCase):
    """An ACCEPT needs two independent compares that both say ACCEPT. Calibration on 2026-10-24 showed one
    compare's bootstrap interval misses run-to-run variance: identical binaries came out SLOWER."""

    def test_two_accepts_accept(self):
        self.assertEqual(tb.replicated(["ACCEPT", "ACCEPT"]), "ACCEPT")

    def test_one_accept_alone_is_not_enough(self):
        self.assertEqual(tb.replicated(["ACCEPT"]), "NO-CHANGE")

    def test_mixed_accept_is_no_change(self):
        self.assertEqual(tb.replicated(["ACCEPT", "NO-CHANGE"]), "NO-CHANGE")
        self.assertEqual(tb.replicated(["NO-CHANGE", "ACCEPT"]), "NO-CHANGE")
        self.assertEqual(tb.replicated(["ACCEPT", "SLOWER"]), "NO-CHANGE")

    def test_fidelity_failure_in_either_rejects(self):
        self.assertEqual(tb.replicated(["ACCEPT", "REJECT-FIDELITY"]), "REJECT-FIDELITY")
        self.assertEqual(tb.replicated(["REJECT-FIDELITY", "ACCEPT"]), "REJECT-FIDELITY")
        self.assertEqual(tb.replicated(["REJECT-FIDELITY"]), "REJECT-FIDELITY")

    def test_slower_needs_both(self):
        self.assertEqual(tb.replicated(["SLOWER", "SLOWER"]), "SLOWER")
        self.assertEqual(tb.replicated(["SLOWER", "NO-CHANGE"]), "NO-CHANGE")

    def test_no_change_stays_no_change(self):
        self.assertEqual(tb.replicated(["NO-CHANGE", "NO-CHANGE"]), "NO-CHANGE")

    def test_the_rule_requires_two(self):
        self.assertEqual(tb.REPLICATES, 2)

    def test_each_replicate_gets_its_own_round_order(self):
        seeds = tb.replicate_seeds(None, 2)
        self.assertEqual(len(set(seeds)), 2)
        self.assertNotEqual(tb.replicate_seeds(None, 2), tb.replicate_seeds(None, 2))  # fresh per compare
        self.assertEqual(tb.replicate_seeds(5, 2), [5, 6])  # reproducible when asked


class CompareRunsReplicates(unittest.TestCase):
    """compare() itself runs the suite REPLICATES times, each with its own seed, and reports the combined verdict."""

    def run_compare(self, decisions):
        import argparse, json, pathlib, tempfile
        calls = []

        def fake_once(suite, wls, bins, rounds, seed, pool=None):
            calls.append(seed)
            ratio = {"ACCEPT": 0.7, "NO-CHANGE": 1.0, "SLOWER": 1.3, "REJECT-FIDELITY": 0.7}[decisions[len(calls) - 1]]
            rs = [{"plain": 1.0, "base": 2.0, "cand": 2.0 * ratio}] * 5
            return {"w": rs}, {"w": {}}, decisions[len(calls) - 1] != "REJECT-FIDELITY"

        saved = (tb.compare_once, tb.setup, tb.workloads)
        tb.compare_once, tb.setup, tb.workloads = fake_once, lambda *a: None, lambda *a: []
        try:
            out = pathlib.Path(tempfile.mkdtemp(), "r.json")
            args = argparse.Namespace(suite=".", only="", base="b", cand="c", rounds=5, seed=None,
                                      replicates=tb.REPLICATES, out=str(out))
            rc = tb.compare(args)
        finally:
            tb.compare_once, tb.setup, tb.workloads = saved
        return rc, calls, json.loads(out.read_text())

    def test_two_runs_with_distinct_seeds(self):
        _, calls, res = self.run_compare(["ACCEPT", "ACCEPT"])
        self.assertEqual(len(calls), 2)
        self.assertNotEqual(calls[0], calls[1])
        self.assertEqual(res["verdict"]["decision"], "ACCEPT")
        self.assertEqual([r["verdict"]["decision"] for r in res["replicates"]], ["ACCEPT", "ACCEPT"])

    def test_mixed_replicates_report_no_change(self):
        rc, _, res = self.run_compare(["ACCEPT", "NO-CHANGE"])
        self.assertEqual(res["verdict"]["decision"], "NO-CHANGE")
        self.assertEqual(rc, 0)

    def test_fidelity_failure_in_second_rejects(self):
        rc, _, res = self.run_compare(["ACCEPT", "REJECT-FIDELITY"])
        self.assertEqual(res["verdict"]["decision"], "REJECT-FIDELITY")
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
