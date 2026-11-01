# jade:ring local
import json
import os
import sys

import pathlib
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import manifest  # noqa: E402

NONCE = "00" * 32


def base(**kw):
    m = {
        "tracecheck": 1, "family": "open-family", "seed": 42, "params": {"n": 1}, "nonce": NONCE,
        "procs": [{"id": "p0", "pid": 100, "nspid": [100], "parent": None, "kind": "root", "exe": "/x", "comm": "x"}],
        "accesses": [{"proc": "p0", "op": "read", "path": "/w/a", "ino": 1, "dev": 2, "size": 3,
                      "digest": "ab" * 32, "expect": "record", "dimension": "files", "gap_kinds": [], "note": ""}],
        "expect_run": {"attestation": "present", "complete_allowed": True, "must_report_attach_failure": False},
    }
    m.update(kw)
    return m


class T(unittest.TestCase):
    def test_sign_and_verify_roundtrip(self):
        m = manifest.sign(base(), NONCE)
        assert len(m["hmac"]) == 64
        assert manifest.verify(m, NONCE) is True


    def test_tamper_rejected(self):
        m = manifest.sign(base(), NONCE)
        m["accesses"][0]["path"] = "/w/b"
        assert manifest.verify(m, NONCE) is False
        assert manifest.verify(manifest.sign(base(), NONCE), "11" * 32) is False


    def test_canonical_is_sorted_and_compact(self):
        c = manifest.canonical({"b": 1, "a": [1, {"z": 0, "y": None}]})
        assert c == b'{"a":[1,{"y":null,"z":0}],"b":1}'


    def test_validate_catches_bad_shapes(self):
        assert manifest.validate(manifest.sign(base(), NONCE)) == []
        bad = base()
        bad["accesses"][0]["proc"] = "nope"
        bad["accesses"][0]["op"] = "frobnicate"
        bad["accesses"][0]["expect"] = "maybe"
        errs = manifest.validate(bad)
        assert any("unknown proc" in e for e in errs)
        assert any("op" in e for e in errs)
        assert any("expect" in e for e in errs)


    def test_merge_children(self):
        with tempfile.TemporaryDirectory() as _td:
            tmp_path = pathlib.Path(_td)
            root = base()
            child = {"procs": [{"id": "p1", "pid": 101, "nspid": [101], "parent": "p0", "kind": "fork", "exe": "/x", "comm": "x"}],
                     "accesses": [{"proc": "p1", "op": "write", "path": "/w/c", "ino": 9, "dev": 2, "size": 0,
                                   "digest": None, "expect": "record", "dimension": "files", "gap_kinds": [], "note": ""}]}
            p = tmp_path / "m.json"
            p.write_text(json.dumps(root))
            (tmp_path / "m.json.p1").write_text(json.dumps(child))
            merged = manifest.merge(str(p))
            assert [x["id"] for x in merged["procs"]] == ["p0", "p1"]
            assert len(merged["accesses"]) == 2
            assert manifest.validate(merged) == []


    def test_merge_rejects_dangling_parent(self):
        with tempfile.TemporaryDirectory() as _td:
            tmp_path = pathlib.Path(_td)
            p = tmp_path / "m.json"
            p.write_text(json.dumps(base()))
            (tmp_path / "m.json.p1").write_text(json.dumps({"procs": [{"id": "p1", "pid": 1, "nspid": [1], "parent": "ghost",
                                                                       "kind": "fork", "exe": "/x", "comm": "x"}], "accesses": []}))
            with self.assertRaises(manifest.ManifestError):
                manifest.merge(str(p))

    def test_a_finalized_manifest_scores_again_beside_its_fragments(self):
        # run_case saves the merged, signed manifest over the root and keeps the child fragments beside it:
        # loading it again must not merge them a second time
        with tempfile.TemporaryDirectory() as _td:
            tmp_path = pathlib.Path(_td)
            child = {"procs": [{"id": "p1", "pid": 101, "nspid": [101], "parent": "p0", "kind": "fork", "exe": "/x", "comm": "x"}],
                     "accesses": []}
            p = tmp_path / "manifest.json"
            p.write_text(json.dumps(base()))
            (tmp_path / "manifest.json.p1").write_text(json.dumps(child))
            nonce = "11" * 32
            final = manifest.sign(manifest.merge(str(p)), nonce)
            p.write_text(json.dumps(final))
            again = manifest.load(str(p), nonce)
            assert [x["id"] for x in again["procs"]] == ["p0", "p1"]
            # an unsigned root still merges its fragments, including the emitters' own form ("hmac": null,
            # scenarios/manifest.h and scenarios/py/scen.py)
            p.write_text(json.dumps(base()))
            assert [x["id"] for x in manifest.load(str(p))["procs"]] == ["p0", "p1"]
            p.write_text(json.dumps(dict(base(), hmac=None)))
            assert [x["id"] for x in manifest.load(str(p))["procs"]] == ["p0", "p1"]


if __name__ == "__main__":
    unittest.main()
