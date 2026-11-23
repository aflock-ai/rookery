# jade:ring local
"""Tests for the sealed scorer's two shell scripts, run against stubs only: no host, no cilock, no root.
Run: python3 -B ./test_score_sealed.py
"""
import base64
import io
import json
import os
import pathlib
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
HZ01 = HERE / "score_sealed_hz01.sh"
WRAPPER = HERE / "score_sealed_wrapper.sh"


def stub(d, name, body):
    p = d / name
    p.write_text("#!/bin/sh\n" + body)
    p.chmod(p.stat().st_mode | stat.S_IXUSR)


# Stands in for tracecheck.py: a split writes one verdict.json per case of --split-path, unless FAKE_FAIL names it
# (it then writes nothing and exits 1) or FAKE_DROP names a case id (that case gets no verdict).
FAKE_TRACECHECK = r'''
import json, os, sys
cmd, a = sys.argv[1], sys.argv[2:]
def opt(k):
    return a[a.index(k) + 1]
fail = os.environ.get("FAKE_FAIL", "").split(",")
if cmd == "build":
    sys.exit(0)
if cmd == "split":
    sp = opt("--split-path")
    if os.path.basename(sp) in fail:
        print("Traceback: infra failure in sealed/a/0001 SECRET-MARKER", file=sys.stderr); sys.exit(1)
    for c in json.load(open(sp))["cases"]:
        if c["id"] == os.environ.get("FAKE_DROP"):
            continue
        d = os.path.join(opt("--out"), c["id"].replace("/", "_"))
        os.makedirs(d, exist_ok=True)
        json.dump({"case": c["id"], "family": c["family"], "verdict": "PASS"}, open(os.path.join(d, "verdict.json"), "w"))
    sys.exit(0)
if cmd == "rescore":
    sys.exit(1 if "rescore" in fail else 0)
if cmd == "report":
    rows = [{"n": 1, "PASS": 1, "PASS_GAP": 0, "FAIL": 0, "SILENT_LOSS": 0, "FALSE_COMPLETE": 0}]
    json.dump(rows, open(opt("--json"), "w")); print("table"); sys.exit(0)
sys.exit(2)
'''


class Hz01(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        t = pathlib.Path(self._td.name)
        self.d = t / "holdout"
        (self.d / "sealed-families").mkdir(parents=True)
        (self.d / "sealed-families" / "scen_sealed.c").write_text("int main(void){return 0;}\n")
        (self.d / "sealed.json").write_text(json.dumps({"cases": [{"id": "sealed/a/0000", "family": "a"}, {"id": "sealed/a/0001", "family": "a"}]}))
        (self.d / "sealed_extra.json").write_text(json.dumps({"families": ["x"], "cases": [{"id": "sealed/x/0000", "family": "x"}]}))
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, data in (("./tracecheck.py", FAKE_TRACECHECK), ("./scenarios/scen.c", ""), ("./scenarios/manifest.h", "")):
                b = data.encode()
                ti = tarfile.TarInfo(name); ti.size = len(b)
                tf.addfile(ti, io.BytesIO(b))
        self.hb64 = t / "harness.b64"
        self.hb64.write_bytes(base64.b64encode(buf.getvalue()))
        self.cl = t / "cilock"
        self.cl.write_bytes(b"not a real cilock")
        self.bin = t / "bin"
        self.bin.mkdir()
        # gcc writes its -o target; root and musl are what the stubs say they are
        stub(self.bin, "gcc", 'while [ $# -gt 0 ]; do [ "$1" = -o ] && : > "$2"; shift; done\n')
        stub(self.bin, "musl-gcc", "exit 0\n")
        stub(self.bin, "id", "echo 0\n")
        stub(self.bin, "sha256sum", f'"{sys.executable}" -c "import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],\'rb\').read()).hexdigest(), sys.argv[1])" "$1"\n')

    def tearDown(self):
        self._td.cleanup()

    def run_hz01(self, note="note", **env):
        e = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}", TRACECHECK_SEALED_DIR=str(self.d), **env)
        return subprocess.run(["sh", str(HZ01), str(self.hb64), str(self.cl), note], env=e, capture_output=True, text=True)

    def ledger(self):
        p = self.d / "ledger.tsv"
        return p.read_text() if p.exists() else ""

    def test_all_cases_scored(self):
        r = self.run_hz01()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("n=1 PASS=1", r.stdout)
        self.assertEqual(len(self.ledger().splitlines()), 1)

    def test_note_with_tabs_and_newlines_stays_one_row(self):
        r = self.run_hz01(note="a\tb\nscore\tforged")
        self.assertEqual(r.returncode, 0, r.stderr)
        rows = self.ledger().splitlines()
        self.assertEqual(len(rows), 1, rows)
        self.assertEqual(len(rows[0].split("\t")), 5, rows[0])
        self.assertTrue(rows[0].endswith("a b score forged"), rows[0])

    def test_failed_second_split_is_not_scored(self):
        r = self.run_hz01(FAKE_FAIL="sealed_extra.json")
        self.assertEqual(r.returncode, 8, r.stdout + r.stderr)
        self.assertIn("split(sealed_extra.json)", r.stderr)
        self.assertNotIn("PASS=", r.stdout)
        self.assertEqual(self.ledger(), "")

    def test_failed_split_log_stays_on_the_host(self):
        for env in ({"FAKE_FAIL": "sealed_extra.json"}, {"FAKE_FAIL": "sealed.json,sealed_extra.json"}):
            r = self.run_hz01(**env)
            self.assertNotEqual(r.returncode, 0)
            self.assertNotIn("SECRET-MARKER", r.stdout + r.stderr)
            self.assertNotIn("sealed/a/0001", r.stdout + r.stderr)

    def test_failed_rescore_is_not_scored(self):
        r = self.run_hz01(FAKE_FAIL="rescore")
        self.assertEqual(r.returncode, 8, r.stdout + r.stderr)
        self.assertEqual(self.ledger(), "")

    def test_sealed_compile_diagnostics_stay_on_the_host(self):
        """A compiler error quotes the sealed source; it goes to a log on hz-01, never to the caller."""
        stub(self.bin, "gcc", 'for a in "$@"; do case "$a" in *scen_sealed.c) echo "scen_sealed.c:3: error: SECRET-MARKER open(\\"/sealed/x\\")" >&2; exit 1;; esac; done\n'
                              'while [ $# -gt 0 ]; do [ "$1" = -o ] && : > "$2"; shift; done\n')
        r = self.run_hz01()
        self.assertEqual(r.returncode, 6, r.stdout + r.stderr)
        self.assertNotIn("SECRET-MARKER", r.stdout + r.stderr)
        self.assertIn("sealed families FAILED to build", r.stderr)

    def test_overlapping_runs_share_no_mutable_files(self):
        """Two scorer runs started in the same second (or at once) get their own harness, families build and run
        directories: neither can extract, compile or score the other's harness, and the shared sealed-families
        directory is read, never written."""
        stub(self.bin, "date", "echo 20261108T000000Z\n")
        for _ in range(2):
            r = self.run_hz01()
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(len(list((self.d / "runs").iterdir())), 2)
        self.assertEqual(len(list((self.d / "harness").iterdir())), 2)
        self.assertEqual(sorted(p.name for p in (self.d / "sealed-families").iterdir()), ["scen_sealed.c"])
        self.assertEqual(len(self.ledger().splitlines()), 2)

    def test_case_without_verdict_is_not_scored(self):
        r = self.run_hz01(FAKE_DROP="sealed/a/0001")
        self.assertEqual(r.returncode, 8, r.stdout + r.stderr)
        self.assertIn("1 of 3 sealed cases have no verdict", r.stderr)
        self.assertNotIn("sealed/a/0001", r.stdout + r.stderr)  # a sealed case id is never printed
        self.assertEqual(self.ledger(), "")


class Wrapper(unittest.TestCase):
    """The NOTE reaches score_sealed_hz01.sh as one argument, byte for byte, whatever quotes or ; it holds."""

    SCORER_RUN = 'sh "$X/sealed/score_sealed_hz01.sh"'

    def remote_commands(self, note):
        """Runs the wrapper against stubs and returns every command it sent through jade fleet exec."""
        with tempfile.TemporaryDirectory() as td:
            t = pathlib.Path(td)
            b = t / "bin"
            b.mkdir()
            rec = t / "rec"
            rec.mkdir()
            stub(b, "scp", 'echo fake-cilock > "$3"\n')
            stub(b, "python3", "cat >/dev/null\n")
            stub(b, "shasum", "echo " + "ab" * 32 + "  x\n")
            stub(b, "jade", f'n=$(ls "{rec}" | wc -l | tr -d " "); printf "%s" "$7" > "{rec}/$n"\n'
                            'case "$7" in *TRANSFER_OK*) echo TRANSFER_OK;; esac\n')
            e = dict(os.environ, PATH=f"{b}:{os.environ['PATH']}")
            r = subprocess.run(["sh", str(WRAPPER), "host:/cilock", note], env=e, capture_output=True, text=True, cwd=td)
            self.assertEqual(r.returncode, 0, r.stderr)
            return [p.read_text() for p in sorted(rec.iterdir(), key=lambda p: int(p.name))]

    def test_scorer_runs_from_a_fresh_root_owned_directory(self):
        """The scorer runs as root on hz-01. A fixed path in a world-writable directory lets any local user
        pre-create it and swap the script before sh opens it, so it is extracted into a new mktemp -d."""
        cmd = next(c for c in self.remote_commands("n") if "score_sealed_hz01.sh" in c)
        self.assertNotIn("/tmp", cmd, "the root-run command names a fixed path under /tmp")
        self.assertIn('X=$(mktemp -d)', cmd)
        self.assertIn('-C "$X"', cmd)
        self.assertIn(self.SCORER_RUN + " ", cmd)

    def test_each_run_ships_its_harness_in_a_private_file(self):
        """A fixed $DST/in/harness.b64 is overwritten by an overlapping run between the scorer's extract and its hash,
        so the ledger could name harness B for a score of harness A. The archive is written inside the run's own
        mktemp -d and the scorer is given that path."""
        cmd = next(c for c in self.remote_commands("n") if "score_sealed_hz01.sh" in c)
        self.assertNotIn("in/harness.b64", cmd)
        self.assertIn('> "$X/harness.b64"', cmd)
        self.assertIn(self.SCORER_RUN + ' "$X/harness.b64"', cmd)

    def test_scorer_command_fits_one_linux_argument(self):
        """The scorer command carries the harness archive inline, and on hz-01 sshd hands it to sh -c as ONE argument.
        Linux refuses any single argument over MAX_ARG_STRLEN (128 KiB) with E2BIG, which sh reports as exit 126.
        The whole tracecheck directory, tests included, outgrew that on 2026-11-12; only what the scorer runs ships."""
        cmd = next(c for c in self.remote_commands("n") if "score_sealed_hz01.sh" in c)
        self.assertLess(len(cmd.encode()), 96 * 1024, "the scorer command leaves no headroom under Linux's 128 KiB argument cap")

    def test_harness_archive_holds_only_what_the_scorer_runs(self):
        with tempfile.TemporaryDirectory() as td:
            names = set(self.shipped_names(pathlib.Path(td)))
        for need in ("./tracecheck.py", "./manifest.py", "./oracle.py", "./dims.json", "./scenarios/scen.c",
                     "./scenarios/manifest.h", "./scenarios/py/scen.py", "./splits/dev.json",
                     "./sealed/score_sealed_hz01.sh"):
            self.assertIn(need, names)
        self.assertFalse([n for n in names if os.path.basename(n).startswith("test_")], names)

    def shipped_names(self, t):
        """Runs the wrapper with a jade stub that decodes the scorer command's archive and lists its members."""
        b = t / "bin"
        b.mkdir()
        stub(b, "scp", 'echo fake-cilock > "$3"\n')
        stub(b, "python3", "cat >/dev/null\n")
        stub(b, "shasum", "echo " + "ab" * 32 + "  x\n")
        stub(b, "jade", f'case "$7" in *TRANSFER_OK*) echo TRANSFER_OK;; *score_sealed_hz01.sh*) printf "%s" "$7" > "{t}/cmd";; esac\n')
        r = subprocess.run(["sh", str(WRAPPER), "host:/cilock", "n"], env=dict(os.environ, PATH=f"{b}:{os.environ['PATH']}"),
                           capture_output=True, text=True, cwd=t)
        self.assertEqual(r.returncode, 0, r.stderr)
        hb64 = (t / "cmd").read_text().split("printf '%s' '", 1)[1].split("'", 1)[0]
        with tarfile.open(fileobj=io.BytesIO(base64.b64decode(hb64)), mode="r:gz") as tf:
            return [m.name for m in tf.getmembers() if m.isfile()]

    def test_scorer_writes_no_fixed_path_in_a_shared_directory(self):
        """The same holds inside the scorer: its prerequisite probe compiles into a private mktemp -d."""
        body = HZ01.read_text()
        self.assertNotIn("/tmp/", body)
        self.assertIn("mktemp -d", body)

    def remote_argv(self, note):
        with tempfile.TemporaryDirectory() as td:
            t = pathlib.Path(td)
            b = t / "bin"
            b.mkdir()
            rec = t / "rec"
            rec.mkdir()
            stub(b, "scp", 'echo fake-cilock > "$3"\n')  # scp -q SRC DST
            stub(b, "python3", "cat >/dev/null\n")  # the TCP relay: never connects anywhere
            stub(b, "shasum", "echo " + "ab" * 32 + "  x\n")
            # jade fleet exec mint-hz-01 -- sh -c CMD: record CMD, answer the transfer check
            stub(b, "jade", f'n=$(ls "{rec}" | wc -l | tr -d " "); printf "%s" "$7" > "{rec}/$n"\n'
                            'case "$7" in *TRANSFER_OK*) echo TRANSFER_OK;; esac\n')
            e = dict(os.environ, PATH=f"{b}:{os.environ['PATH']}")
            r = subprocess.run(["sh", str(WRAPPER), "host:/cilock", note], env=e, capture_output=True, text=True, cwd=td)
            self.assertEqual(r.returncode, 0, r.stderr)
            cmd = next(p.read_text() for p in sorted(rec.iterdir()) if self.SCORER_RUN + " " in p.read_text())
            # run the command's argument list for real, with the scorer swapped for a printer of its argv
            head, tail = cmd.split(self.SCORER_RUN, 1)
            out = subprocess.run(["sh", "-c", f'for a in {tail}; do printf "<%s>\\n" "$a"; done'],
                                 capture_output=True, text=True, cwd=td)
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertFalse((t / "PWNED").exists(), "NOTE ran as a command")
            return out.stdout

    def test_note_with_quotes_and_command(self):
        note = "Cole's run'; touch PWNED; #"
        argv = self.remote_argv(note)
        self.assertEqual(argv.splitlines()[-1], f"<{note}>")
        self.assertEqual(len(argv.splitlines()), 3)

    def test_empty_note(self):
        self.assertEqual(self.remote_argv("").splitlines()[-1], "<>")

    def test_failed_scorer_output_is_not_forwarded(self):
        """Whatever a failing scorer prints, the wrapper passes on only its exit status and its own fixed lines."""
        with tempfile.TemporaryDirectory() as td:
            t = pathlib.Path(td)
            b = t / "bin"
            b.mkdir()
            stub(b, "scp", 'echo fake-cilock > "$3"\n')
            stub(b, "python3", "cat >/dev/null\n")
            stub(b, "shasum", "echo " + "ab" * 32 + "  x\n")
            stub(b, "jade", 'case "$7" in *TRANSFER_OK*) echo TRANSFER_OK;; '
                            '*score_sealed_hz01.sh*) echo "score_sealed: step FAILED: split(sealed.json)=1"; '
                            'echo "Traceback in sealed/a/0001 SECRET-MARKER"; echo "SECRET-MARKER" >&2; exit 8;; esac\n')
            e = dict(os.environ, PATH=f"{b}:{os.environ['PATH']}")
            r = subprocess.run(["sh", str(WRAPPER), "host:/cilock", "n"], env=e, capture_output=True, text=True, cwd=td)
            self.assertEqual(r.returncode, 8, r.stdout + r.stderr)
            self.assertNotIn("SECRET-MARKER", r.stdout + r.stderr)
            self.assertNotIn("sealed/a/0001", r.stdout + r.stderr)
            self.assertIn("score_sealed: step FAILED", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
