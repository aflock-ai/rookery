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

        def fake_once(suite, wls, bins, rounds, seed):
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
