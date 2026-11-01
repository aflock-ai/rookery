"""tracecheck manifest v1: the ground truth a scenario program emits about the accesses it made.

Schema: HARNESS-tbharn.md §2 (vulnhash-exp/tracecomp). Canonical JSON = sorted keys, no whitespace, UTF-8.
HMAC-SHA256 keyed by the run nonce binds the manifest to the run the harness started.
"""
import glob
import hashlib
import hmac
import json

OPS = {"read", "write", "create", "truncate", "rename", "unlink", "link", "mmap-read", "exec", "sendfile-read",
       "splice-read", "fd-recv", "open-path", "stat-only"}
EXPECTS = {"record", "record-or-gap", "gap", "unobserved-ok"}
DIMENSIONS = {"files", "exec", "network", "products"}
KINDS = {"root", "fork", "vfork", "clone", "clone-newpid", "thread", "exec", "daemon", "reparented"}
SIGNED_FIELDS = ("tracecheck", "family", "seed", "params", "nonce", "procs", "accesses", "expect_run")


class ManifestError(Exception):
    pass


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _body(m):
    return {k: m.get(k) for k in SIGNED_FIELDS}


def sign(m, nonce_hex):
    m = dict(m)
    m["nonce"] = nonce_hex
    m["hmac"] = hmac.new(bytes.fromhex(nonce_hex), canonical(_body(m)), hashlib.sha256).hexdigest()
    return m


def verify(m, nonce_hex):
    if m.get("nonce") != nonce_hex or "hmac" not in m:
        return False
    want = hmac.new(bytes.fromhex(nonce_hex), canonical(_body(m)), hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, m["hmac"])


def validate(m):
    errs = []
    if m.get("tracecheck") != 1:
        errs.append("tracecheck version must be 1")
    for k in ("family", "seed", "procs", "accesses", "expect_run"):
        if k not in m:
            errs.append(f"missing {k}")
    ids = {}
    for p in m.get("procs", []):
        if p.get("id") in ids:
            errs.append(f"duplicate proc id {p.get('id')}")
        ids[p.get("id")] = p
        if p.get("kind") not in KINDS:
            errs.append(f"proc {p.get('id')}: bad kind {p.get('kind')}")
        if not isinstance(p.get("nspid"), list) or not p["nspid"]:
            errs.append(f"proc {p.get('id')}: nspid must be a non-empty list")
        if p.get("parent") is not None and p["parent"] not in ids and p["parent"] not in {q.get("id") for q in m.get("procs", [])}:
            errs.append(f"proc {p.get('id')}: unknown parent {p['parent']}")
    for i, a in enumerate(m.get("accesses", [])):
        if a.get("proc") not in ids:
            errs.append(f"access {i}: unknown proc {a.get('proc')}")
        if a.get("op") not in OPS:
            errs.append(f"access {i}: bad op {a.get('op')}")
        if a.get("expect") not in EXPECTS:
            errs.append(f"access {i}: bad expect {a.get('expect')}")
        if a.get("dimension") not in DIMENSIONS:
            errs.append(f"access {i}: bad dimension {a.get('dimension')}")
        if not isinstance(a.get("path"), str) or not a["path"].startswith("/"):
            errs.append(f"access {i}: path must be absolute")
        for alt in a.get("alt_procs") or []:
            if alt not in ids:
                errs.append(f"access {i}: unknown alt proc {alt}")
        d = a.get("digest")
        if d is not None and (not isinstance(d, str) or len(d) != 64):
            errs.append(f"access {i}: digest must be sha256 hex or null")
    return errs


def merge(root_path):
    """Merge `<root>.<id>` child manifests into the root manifest (procs then accesses, child order by name).
    A root whose hmac is set is the finalized, merged manifest the harness signed (run_case saves it over the
    root and keeps the fragments beside it): its fragments are already in it and are not merged again. The
    scenario emitters write an unsigned root as "hmac": null, which still merges."""
    m = json.load(open(root_path))
    children = [] if m.get("hmac") else sorted(glob.glob(root_path + ".*"))
    for child in children:
        c = json.load(open(child))
        m["procs"] = m.get("procs", []) + c.get("procs", [])
        m["accesses"] = m.get("accesses", []) + c.get("accesses", [])
    known = {p["id"] for p in m["procs"]}
    for p in m["procs"]:
        if p.get("parent") is not None and p["parent"] not in known:
            raise ManifestError(f"proc {p['id']} has unknown parent {p['parent']}")
    errs = validate(m)
    if errs:
        raise ManifestError("; ".join(errs))
    return m


def load(path, nonce_hex=None):
    m = merge(path)
    if nonce_hex is not None and not verify(m, nonce_hex):
        raise ManifestError("manifest hmac does not verify against the run nonce")
    return m
