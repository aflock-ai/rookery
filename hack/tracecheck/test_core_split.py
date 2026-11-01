# jade:ring local
import hashlib
import json
import os
import subprocess
import sys
import pathlib
import tempfile
import unittest

HERE = os.path.dirname(__file__)
TOOL = os.path.join(HERE, "splits", "split_tracecheck.py")


class T(unittest.TestCase):
    def test_dev_split_is_reproducible(self):
        with tempfile.TemporaryDirectory() as _td:
            tmp_path = pathlib.Path(_td)
            v40 = tmp_path / "v40.list"
            v40.write_text("/c/w1-pypi/a\n/c/w1-pypi/a-ctl\n")
            out = tmp_path / "dev.json"
            subprocess.run([sys.executable, TOOL, "dev", "-", str(v40), "/dev/null", str(out)], check=True, capture_output=True)
            d = json.load(open(out))
            assert d["split"] == "dev" and d["builds"] == ["/c/w1-pypi/a", "/c/w1-pypi/a-ctl"]
            first = d["cases"][0]
            want = int.from_bytes(hashlib.sha256(b"tracecheck-dev:open-family:0").digest()[:8], "big") & 0x7FFFFFFFFFFFFFFF
            assert first == {"id": "dev/open-family/0000", "family": "open-family", "seed": want}
            assert len({c["seed"] for c in d["cases"]}) == len(d["cases"])


    def test_committed_dev_split_matches_tool(self):
        with tempfile.TemporaryDirectory() as _td:
            tmp_path = pathlib.Path(_td)
            committed = json.load(open(os.path.join(HERE, "splits", "dev.json")))
            v40 = tmp_path / "v40.list"
            v40.write_text("\n".join(committed["builds"]) + "\n")
            out = tmp_path / "dev.json"
            subprocess.run([sys.executable, TOOL, "dev", "-", str(v40), "/dev/null", str(out)], check=True, capture_output=True)
            assert json.load(open(out)) == committed


    def test_sealed_split_differs_and_keeps_pairs(self):
        with tempfile.TemporaryDirectory() as _td:
            tmp_path = pathlib.Path(_td)
            w1 = tmp_path / "w1.list"
            lines = []
            for s, n in (("debian-fresh", 3), ("w1-Packagist", 4), ("w1-cachefix", 9), ("w1-gem", 3), ("w1-maven", 3), ("w1-npm", 4), ("w1-pypi", 4)):
                for i in range(n):
                    lines += [f"/c/{s}/g{i}", f"/c/{s}/g{i}-ctl"]
            w1.write_text("\n".join(lines) + "\n")
            used = tmp_path / "used"
            used.write_text("/c/w1-pypi/g0\n")
            out = tmp_path / "sealed.json"
            subprocess.run([sys.executable, TOOL, "sealed", "ab" * 32, str(w1), str(used), str(out)], check=True, capture_output=True)
            d = json.load(open(out))
            assert len(d["builds"]) == 40 and "/c/w1-pypi/g0" not in d["builds"]
            groups = {b[:-4] if b.endswith("-ctl") else b for b in d["builds"]}
            assert all(g in d["builds"] and g + "-ctl" in d["builds"] for g in groups)
            dev = json.load(open(os.path.join(HERE, "splits", "dev.json")))
            assert not ({c["seed"] for c in d["cases"]} & {c["seed"] for c in dev["cases"]})
            out2 = tmp_path / "sealed2.json"
            subprocess.run([sys.executable, TOOL, "sealed", "cd" * 32, str(w1), str(used), str(out2)], check=True, capture_output=True)
            assert json.load(open(out2))["builds"] != d["builds"]


if __name__ == "__main__":
    unittest.main()
