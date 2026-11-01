# jade:ring local
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tracecheck  # noqa: E402


def row(**kw):
    r = {"family": "open-family", "column": "6.8", "PASS": 1, "PASS_GAP": 0, "FAIL": 0, "n": 1}
    for k in tracecheck.HARD_COUNTS:
        r[k] = 0
    r.update(kw)
    return r


class T(unittest.TestCase):
    def test_ci_fails_on_every_hard_outcome_not_only_errors(self):
        for k in tracecheck.HARD_COUNTS:
            res = [{"family": "open-family", "column": "6.8", "verdict": "FAIL", "counts": {k: 1}}]
            assert tracecheck.ci_failures(res, [row(FAIL=1, **{k: 1})], None), k
        assert tracecheck.ci_failures([{"verdict": "ERROR", "counts": {}}], [], None)
        assert not tracecheck.ci_failures([{"verdict": "PASS", "counts": {}}, {"verdict": "PASS_GAP", "counts": {}}], [row()], None)

    def test_ci_baseline_gates_every_hard_count(self):
        base = [row(FAIL=1, SILENT_LOSS=2)]
        res = [{"family": "open-family", "column": "6.8", "verdict": "FAIL", "counts": {"SILENT_LOSS": 2}}]
        assert not tracecheck.ci_failures(res, [row(FAIL=1, SILENT_LOSS=2)], base), "at baseline"
        for k in tracecheck.HARD_COUNTS:
            if k == "SILENT_LOSS":
                continue
            assert tracecheck.ci_failures(res, [row(FAIL=1, SILENT_LOSS=2, **{k: 1})], base), k
        # a family/column the baseline does not list has a baseline of zero
        assert tracecheck.ci_failures(res, [row(family="paths", FAIL=1, WRONG_DIGEST=1)], base)

    def test_ci_baseline_gates_lineage_and_run_failures(self):
        # a wrong parent or a missed run expectation fails a case with zero hard access counts
        base = [row()]
        for extra in ({"lineage": {"bad_parent": 1}}, {"lineage": {"missing_silent": 1}}, {"run": {"failures": ["x"]}}):
            res = [dict({"family": "open-family", "column": "6.8", "verdict": "FAIL", "counts": {}}, **extra)]
            rows = [row(FAIL=1)]
            assert tracecheck.ci_failures(res, rows, base), extra
        # at the baseline's own FAIL count it passes
        res = [{"family": "open-family", "column": "6.8", "verdict": "FAIL", "counts": {}, "lineage": {"bad_parent": 1}}]
        assert not tracecheck.ci_failures(res, [row(FAIL=1)], [row(FAIL=1)])

    def test_a_saved_verdict_is_reused_only_for_the_same_candidate(self):
        with tempfile.TemporaryDirectory() as td:
            want = {"case": "dev/x/0000", "family": "x", "seed": 7, "range": "dev",
                    "cilock_sha256": "a" * 64, "scen_sha256": "b" * 64, "capture": "trace:ebpf", "variant": "glibc-dynamic",
                    "column": "6.8"}
            json.dump(want, open(os.path.join(td, "meta.json"), "w"))
            assert tracecheck.reusable(td, want)
            for k, other in (("cilock_sha256", "c" * 64), ("scen_sha256", "d" * 64), ("capture", "trace:ptrace"),
                             ("variant", "musl-static"), ("column", "6.1"),
                             # Codex #16206: a --split-path split can keep an id and change the seed, family or range
                             ("seed", 8), ("family", "y"), ("range", "sealed"), ("case", "dev/x/0001")):
                assert not tracecheck.reusable(td, dict(want, **{k: other})), k
            os.remove(os.path.join(td, "meta.json"))
            assert not tracecheck.reusable(td, want), "no record of what produced it"

    def test_an_unbuilt_variant_is_an_error_never_a_skipped_case(self):
        # Codex #16206: with no variant built the split returned nothing and the CI subset passed
        with tempfile.TemporaryDirectory() as td:
            split = os.path.join(td, "s.json")
            json.dump({"cases": [{"id": "dev/open-family/0000", "family": "open-family", "seed": 1}]}, open(split, "w"))
            cl = os.path.join(td, "cilock")
            pathlib.Path(cl).write_text("x")
            real_open = open

            def fake_open(path, *a, **kw):
                if str(path).endswith("built.json"):
                    import io
                    return io.StringIO(json.dumps({"glibc-dynamic": {"ok": False}}))
                return real_open(path, *a, **kw)

            with mock.patch("builtins.open", side_effect=fake_open):
                res = tracecheck.run_split("dev", cl, os.path.join(td, "out"), split_path=split)
        assert [r["verdict"] for r in res] == ["ERROR"], res
        assert tracecheck.ci_failures(res, [], None)

    def test_a_reused_verdict_is_rescored_with_the_current_oracle(self):
        # Codex #16206 r8: a cached PASS from an older scoring rule must not stand when the rule changed
        with tempfile.TemporaryDirectory() as td:
            json.dump({"procs": [], "accesses": [], "expect_run": {"attestation": "present"}},
                      open(os.path.join(td, "manifest.json"), "w"))
            json.dump({"exit": 0, "case": "c"}, open(os.path.join(td, "meta.json"), "w"))
            json.dump({"verdict": "PASS", "counts": {}, "case": "c", "column": "6.8"}, open(os.path.join(td, "verdict.json"), "w"))
            v = tracecheck.reused_verdict(td)  # no attestation: the current oracle fails it
            assert v["verdict"] == "FAIL" and v["column"] == "6.8"
            assert json.load(open(os.path.join(td, "verdict.json")))["verdict"] == "FAIL"

    def test_a_cached_pass_without_readable_evidence_is_an_error(self):
        # Codex #16206 r9: a missing or corrupt manifest let the saved PASS stand unscored
        for corrupt in (None, "{not json"):
            with tempfile.TemporaryDirectory() as td:
                if corrupt is not None:
                    pathlib.Path(td, "manifest.json").write_text(corrupt)
                json.dump({"exit": 0}, open(os.path.join(td, "meta.json"), "w"))
                json.dump({"verdict": "PASS", "counts": {}, "case": "c", "column": "6.8"}, open(os.path.join(td, "verdict.json"), "w"))
                v = tracecheck.reused_verdict(td)
                assert v["verdict"] == "ERROR" and v["case"] == "c" and v["column"] == "6.8", (corrupt, v)

    def test_a_cached_pass_beside_a_failure_marker_becomes_an_error(self):
        # Codex #16206 r10: rescore_one handed back the saved PASS when a child-failure marker said otherwise
        with tempfile.TemporaryDirectory() as td:
            json.dump({"procs": [], "accesses": []}, open(os.path.join(td, "manifest.json"), "w"))
            json.dump({"exit": 0}, open(os.path.join(td, "meta.json"), "w"))
            json.dump({"verdict": "PASS", "counts": {}, "case": "c"}, open(os.path.join(td, "verdict.json"), "w"))
            pathlib.Path(td, "manifest.json-childfail").write_text("1\n")
            v = tracecheck.reused_verdict(td)
            assert v["verdict"] == "ERROR" and v["case"] == "c", v
            assert json.load(open(os.path.join(td, "verdict.json")))["verdict"] == "ERROR"

    def test_an_interrupted_attempt_is_never_reused_as_a_run_dir(self):
        # Codex #16206 r10: a dir with artifacts and no verdict was run again in place, stale fragments and all
        with tempfile.TemporaryDirectory() as td:
            here = os.path.join(td, "here")
            os.makedirs(os.path.join(here, "scenarios", "bin", "glibc-dynamic"))
            json.dump({"glibc-dynamic": {"ok": True}}, open(os.path.join(here, "scenarios", "bin", "built.json"), "w"))
            pathlib.Path(here, "scenarios", "bin", "glibc-dynamic", "scen").write_text("x")
            sp = os.path.join(td, "split.json")
            json.dump({"range": "dev", "cases": [{"id": "dev/open-family/0000", "family": "open-family", "seed": 1}]}, open(sp, "w"))
            cl = os.path.join(td, "cilock")
            pathlib.Path(cl).write_text("c")
            runs = os.path.join(td, "runs")
            stale = os.path.join(runs, "dev-open-family-0000-glibc-dynamic")
            os.makedirs(stale)
            pathlib.Path(stale, "manifest.json.c1").write_text("{}")
            pathlib.Path(stale, "manifest.json-childfail").write_text("1\n")
            used = []
            def fake_run_case(case_id, family, seed, cilock, out_dir, **kw):
                used.append(out_dir)
                os.makedirs(out_dir)  # as run_case does
                return {"verdict": "PASS", "counts": {}}
            with mock.patch.object(tracecheck, "HERE", here), mock.patch.object(tracecheck, "run_case", side_effect=fake_run_case):
                tracecheck.run_split("dev", cl, runs, split_path=sp)
            assert used == [stale + "-r1"], used
            assert not os.path.exists(os.path.join(stale, "verdict.json"))
            with self.assertRaises(SystemExit):  # and run_case itself never runs into a used dir
                tracecheck.run_case("c", "open-family", 1, cl, stale)

    def test_a_failure_marker_that_cannot_be_read_still_fails(self):
        # Codex #16206 r11: an empty, malformed or unreadable marker counted as no failures
        with tempfile.TemporaryDirectory() as td:
            mp = os.path.join(td, "manifest.json")
            assert tracecheck.child_failures(mp) == 0  # only a missing marker means none
            for body in ("", "x\n", "1\nzz\n"):
                pathlib.Path(mp + "-childfail").write_text(body)
                assert tracecheck.child_failures(mp) >= 1, repr(body)
            os.remove(mp + "-childfail")
            os.mkdir(mp + "-childfail")  # there but unreadable as a file
            assert tracecheck.child_failures(mp) >= 1
            pathlib.Path(mp + "-childfail").rmdir()
            pathlib.Path(mp + "-childfail").write_text("2\n1\n")
            assert tracecheck.child_failures(mp) == 3

    @unittest.skipUnless(sys.platform.startswith("linux"), "scen.c builds on Linux only")
    def test_a_scenario_without_a_manifest_path_writes_nothing(self):
        # Codex #16206 r11: the /dev/stdout default was renamed over by the manifest writer
        src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scenarios", "scen.c")
        body = open(src).read() + open(os.path.join(os.path.dirname(src), "manifest.h")).read()
        assert 'mf_env("TRACECHECK_MANIFEST"' not in body, "every manifest path goes through mf_out()"
        with tempfile.TemporaryDirectory() as td:
            drv = pathlib.Path(td, "drv.c")
            drv.write_text('#define main scen_main\n#include "%s"\n#undef main\n'
                           'int main(void){ mf_write(1,NULL,NULL); return 0; }\n' % src)
            exe = os.path.join(td, "drv")
            subprocess.run(["gcc", "-O0", "-pthread", "-o", exe, str(drv)], check=True, capture_output=True)
            env = {k: v for k, v in os.environ.items() if k != "TRACECHECK_MANIFEST"}
            r = subprocess.run([exe], env=env, capture_output=True, text=True, cwd=td)
            assert r.returncode == 2 and "TRACECHECK_MANIFEST" in r.stderr, (r.returncode, r.stderr)
            assert sorted(os.listdir(td)) == ["drv", "drv.c"]

    @unittest.skipUnless(sys.platform.startswith("linux"), "scen.c builds on Linux only")
    def test_a_failure_that_cannot_be_recorded_ends_the_scenario(self):
        # Codex #16206 r12: scen_fail ignored a marker it could not create (EMFILE, a missing dir)
        src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scenarios", "scen.c")
        with tempfile.TemporaryDirectory() as td:
            drv = pathlib.Path(td, "drv.c")
            drv.write_text('#define main scen_main\n#include "%s"\n#undef main\n'
                           'int main(void){ scen_fail(); return 0; }\n' % src)
            exe = os.path.join(td, "drv")
            subprocess.run(["gcc", "-O0", "-pthread", "-o", exe, str(drv)], check=True, capture_output=True)
            ok = subprocess.run([exe], env=dict(os.environ, TRACECHECK_MANIFEST=os.path.join(td, "m.json")))
            assert ok.returncode == 0 and tracecheck.child_failures(os.path.join(td, "m.json")) == 1
            bad = subprocess.run([exe], env=dict(os.environ, TRACECHECK_MANIFEST=os.path.join(td, "no", "m.json")),
                                 capture_output=True, text=True)
            assert bad.returncode != 0 and "failure marker" in bad.stderr, (bad.returncode, bad.stderr)

    def test_rescoring_keeps_a_harness_failure(self):
        # Codex #16206 r3: a run rejected for a failed child must not become PASS when re-scored
        with tempfile.TemporaryDirectory() as td:
            d = os.path.join(td, "case")
            os.makedirs(d)
            json.dump({"procs": [], "accesses": []}, open(os.path.join(d, "manifest.json"), "w"))
            json.dump({"error": "manifest: 1 scenario process(es) exited with a failure"}, open(os.path.join(d, "meta.json"), "w"))
            json.dump({"verdict": "ERROR", "error": "x"}, open(os.path.join(d, "verdict.json"), "w"))
            pathlib.Path(d, "manifest.json-childfail").write_text("1\n")
            with mock.patch.object(tracecheck.oracle, "score", side_effect=AssertionError("re-scored a harness failure")):
                assert tracecheck.rescore_dir(td) == 0
            assert json.load(open(os.path.join(d, "verdict.json")))["verdict"] == "ERROR"

    def test_run_case_refuses_a_directory_that_already_holds_a_verdict(self):
        # Codex #16206 r3: new metadata beside an old verdict could make reusable() take the old verdict
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "case")
            os.makedirs(out)
            json.dump({"verdict": "PASS"}, open(os.path.join(out, "verdict.json"), "w"))
            with self.assertRaises(SystemExit):
                tracecheck.run_case("c", "open-family", 1, os.path.join(td, "cilock"), out)

    def test_pid_level_is_the_namespace_depth(self):
        import io
        for line, want in (("NSpid:\t1234\n", 0), ("NSpid:\t5000\t100\n", 1)):
            with mock.patch("builtins.open", return_value=io.StringIO("Name:\tx\n" + line)):
                assert tracecheck.pid_level() == want, line

    @unittest.skipUnless(sys.platform.startswith("linux"), "scen.c builds on Linux only")
    def test_a_thread_whose_read_fails_marks_the_scenario_failed(self):
        # Codex #16206 r6: thread_fn returned silently and the root wrote a manifest without the access
        with tempfile.TemporaryDirectory() as td:
            drv = pathlib.Path(td, "drv.c")
            drv.write_text('#define main scen_main\n#include "%s"\n#undef main\nint main(int c, char **v){ (void)c; WORK=v[1]; thread_fn("absent"); return 0; }\n'
                           % os.path.join(os.path.dirname(os.path.abspath(__file__)), "scenarios", "scen.c"))
            exe = os.path.join(td, "drv")
            subprocess.run(["gcc", "-O0", "-pthread", "-o", exe, str(drv)], check=True, capture_output=True)
            os.makedirs(os.path.join(td, "in"))
            mp = os.path.join(td, "manifest.json")
            subprocess.run([exe, td], check=True, env=dict(os.environ, TRACECHECK_MANIFEST=mp))
            assert tracecheck.child_failures(mp) == 1

    def test_the_python_scenario_is_executable_and_rejects_a_failed_child(self):
        # Codex #16206 r7: run_case executes it directly; a failed cat child must not become a declared read
        here = os.path.dirname(os.path.abspath(__file__))
        path = os.path.join(here, "scenarios", "py", "scen.py")
        assert os.access(path, os.X_OK), "scen.py must be committed executable (100755)"
        import importlib.util
        spec = importlib.util.spec_from_file_location("pyscen", path)
        pyscen = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(pyscen)
        failed = subprocess.CompletedProcess([], 1, stdout=b"pid 123\n", stderr=b"cat: boom")
        with mock.patch.object(pyscen.subprocess, "run", return_value=failed):
            with self.assertRaises(SystemExit):
                pyscen.cat_child("/w/a")
        ok = subprocess.CompletedProcess([], 0, stdout=b"pid 123 4\nbytes", stderr=b"")
        with mock.patch.object(pyscen.subprocess, "run", return_value=ok):
            assert pyscen.cat_child("/w/a") == ([123, 4], b"bytes")

    @unittest.skipUnless(sys.platform.startswith("linux"), "scen.c builds on Linux only")
    def test_a_process_or_thread_that_cannot_be_created_fails_the_scenario(self):
        # Codex #16206 r8: fork() == -1 skipped the child branch and wait_all() saw nothing wrong
        src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scenarios", "scen.c")
        with open(src) as f:
            body = f.read()
        import re
        raw = re.findall(r"(?<![a-z_])fork\(\)", body)
        assert len(raw) == 1, "every fork goes through xfork (the one raw call is xfork's own)"
        with tempfile.TemporaryDirectory() as td:
            drv = pathlib.Path(td, "drv.c")
            drv.write_text(
                "#define _GNU_SOURCE\n#include <errno.h>\n#include <sys/types.h>\n#include <pthread.h>\n"
                "pid_t fail_fork(void){ errno=EAGAIN; return -1; }\n"
                "int fail_pthread_create(pthread_t *t, const pthread_attr_t *a, void *(*fn)(void *), void *arg)"
                "{ (void)t; (void)a; (void)fn; (void)arg; return EAGAIN; }\n"
                "#define fork fail_fork\n#define pthread_create fail_pthread_create\n#define main scen_main\n"
                '#include "%s"\n#undef main\n'
                "int main(void){ pthread_t t; if(xfork()!=-1) return 2; if(xthread(&t,thread_fn,\"x\")) return 3; return 0; }\n" % src)
            exe = os.path.join(td, "drv")
            subprocess.run(["gcc", "-O0", "-pthread", "-o", exe, str(drv)], check=True, capture_output=True)
            mp = os.path.join(td, "manifest.json")
            subprocess.run([exe], check=True, env=dict(os.environ, TRACECHECK_MANIFEST=mp))
            assert tracecheck.child_failures(mp) == 2

    def test_standalone_scoring_keeps_a_harness_failure(self):
        # Codex #16206 r5: cmd_score turned a rejected run back into a verdict
        with tempfile.TemporaryDirectory() as td:
            mp = os.path.join(td, "manifest.json")
            json.dump({"procs": [], "accesses": []}, open(mp, "w"))
            pathlib.Path(mp + "-childfail").write_text("1\n")
            args = mock.Mock(manifest=mp, nonce=None, trace=None, exit=0)
            with mock.patch.object(tracecheck.oracle, "score", side_effect=AssertionError("scored a rejected run")):
                assert tracecheck.cmd_score(args) == 1

    def test_the_outside_writer_waits_for_the_scenario_and_reports_done(self):
        # Codex #16206 r5: the write must land inside the run and before the final read
        with tempfile.TemporaryDirectory() as td:
            target = os.path.join(td, "f001")
            pathlib.Path(target).write_bytes(b"old")
            pr = subprocess.Popen([sys.executable, "-c", tracecheck.OUTSIDE_WRITER, target, "0", td])
            import time
            time.sleep(0.3)
            assert pathlib.Path(target).read_bytes() == b"old", "wrote before the scenario said it was running"
            pathlib.Path(td, ".outside-go").write_text("1")
            assert pr.wait(timeout=10) == 0
            assert pathlib.Path(td, ".outside-done").exists() and pathlib.Path(target).read_bytes() != b"old"

    def test_an_empty_result_set_fails(self):
        assert tracecheck.ci_failures([], [], None)
        assert tracecheck.ci_failures([], [], [])

    def test_standalone_scoring_loads_the_inventory_sidecars(self):
        # Codex #16206: cmd_score scored without the sidecars run_case and rescore_dir load
        seen = {}

        def fake_score(m, env, dims, run, inventories=None):
            seen["inv"] = inventories
            return {}

        with tempfile.TemporaryDirectory() as td:
            att = os.path.join(td, "att.json")
            pathlib.Path(att).write_text("{}")
            args = mock.Mock(manifest="m", nonce=None, trace=att, exit=0)
            with mock.patch.object(tracecheck.manifest, "load", return_value={}), \
                    mock.patch.object(tracecheck.oracle, "load_inventories", return_value={"product": [1]}) as li, \
                    mock.patch.object(tracecheck.oracle, "score", side_effect=fake_score):
                tracecheck.cmd_score(args)
        li.assert_called_once_with(att)
        assert seen["inv"] == {"product": [1]}

    def test_the_ci_subset_fails_when_a_required_family_ran_no_case(self):
        res = [{"family": "open-family"}, {"family": "libc-matrix/glibc-dynamic"}]
        fails = tracecheck.ci_coverage_failures(res, ["open-family", "paths", "libc-matrix"])
        assert fails == ["paths: no case ran"], fails

    @unittest.skipUnless(sys.platform.startswith("linux"), "scen.c builds on Linux only")
    def test_the_loader_vector_uses_the_binary_s_own_interpreter(self):
        # Codex #16228 r8: an ia32 build was handed to the x86-64 loader; a static build has no loader to use
        src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scenarios", "scen.c")
        with tempfile.TemporaryDirectory() as td:
            drv = pathlib.Path(td, "drv.c")
            drv.write_text('#define main scen_main\n#include "%s"\n#undef main\n'
                           'int main(void){ char b[4096]; int n=elf_interp("/proc/self/exe",b,sizeof b); '
                           'printf("%%d %%s\\n", n, n>0?b:"-"); return 0; }\n' % src)
            seen = {}
            for name, flags in (("dyn", []), ("static", ["-static"]), ("ia32", ["-m32", "-D_FILE_OFFSET_BITS=64"])):
                exe = os.path.join(td, name)
                if subprocess.run(["gcc", "-O0", "-pthread", *flags, "-o", exe, str(drv)], capture_output=True).returncode:
                    continue  # no static libc or no multilib here
                seen[name] = subprocess.run([exe], capture_output=True, text=True, check=True).stdout.split()
            assert int(seen["dyn"][0]) > 0 and os.access(seen["dyn"][1], os.X_OK), seen
            if "static" in seen:
                assert seen["static"] == ["0", "-"], seen
            if "ia32" in seen:
                assert int(seen["ia32"][0]) > 0 and seen["ia32"][1] != seen["dyn"][1], seen

    def test_the_ci_budget_reaches_every_family(self):
        # Codex #16206: a 24-case cap taken in order never reached paths
        b = tracecheck.ci_budget(tracecheck.CI_FAMILIES, 24)
        assert set(b) == set(tracecheck.CI_FAMILIES) and all(v >= 1 for v in b.values()) and sum(b.values()) == 24, b
        assert all(v >= 1 for v in tracecheck.ci_budget(tracecheck.CI_FAMILIES, 2).values())

    def test_a_failed_scenario_child_is_counted(self):
        # Codex #16206: a child that died before its fragment left a manifest without its accesses
        with tempfile.TemporaryDirectory() as td:
            mp = os.path.join(td, "manifest.json")
            assert tracecheck.child_failures(mp) == 0
            pathlib.Path(mp + "-childfail").write_text("1\n2\n")
            assert tracecheck.child_failures(mp) == 3

    def test_run_case_hands_cilock_absolute_paths(self):
        with tempfile.TemporaryDirectory() as td:
            cwd = os.getcwd()
            os.chdir(td)
            try:
                pathlib.Path("bin").mkdir()
                for name in ("cilock", "scen"):
                    pathlib.Path("bin", name).write_text("#!/bin/sh\nexit 0\n")
                seen = []

                def fake_run(argv, **kw):
                    seen.append((argv, kw.get("cwd")))
                    return subprocess.CompletedProcess(argv, 0, "", "")

                with mock.patch.object(tracecheck.subprocess, "run", side_effect=fake_run), \
                        mock.patch.object(tracecheck, "ensure_key", side_effect=lambda d: os.path.join(d, "key.pem")), \
                        mock.patch.object(tracecheck.time, "sleep"):
                    tracecheck.run_case("c", "open-family", 1, "bin/cilock", "runs/case", scen_bin="bin/scen")
            finally:
                os.chdir(cwd)
            traced = [a for a, c in seen if c is not None]
            assert traced, seen
            argv = traced[0]
            assert os.path.isabs(argv[0]), argv
            for flag in ("-k", "-o"):
                assert os.path.isabs(argv[argv.index(flag) + 1]), (flag, argv)
            assert os.path.isabs(argv[argv.index("--") + 1]), argv


if __name__ == "__main__":
    unittest.main()
