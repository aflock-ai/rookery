#!/usr/bin/env python3
"""Python wrapper scenario: the open-family body through CPython's runtime (io.open, os.open, shutil, subprocess).

Same interface as the C program: `scen.py open-family prep|run`, env TRACECHECK_{SEED,RANGE,WORK,MANIFEST,NONCE}.
Emits a v1 manifest with hmac null; the runner signs it. Stdlib only.
"""
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys


def nspid():
    for line in open("/proc/self/status"):
        if line.startswith("NSpid:"):
            return [int(x) for x in line.split()[1:]]
    return [os.getpid()]


# A child that writes its NSpid line on stdout, then execs /bin/cat on argv[1] in the same pid.
CAT_CHILD = ("import os, sys\n"
             "line = next(x for x in open('/proc/self/status') if x.startswith('NSpid:'))\n"
             "os.write(1, line.encode())\n"
             "os.execv('/bin/cat', ['cat', sys.argv[1]])\n")


class Manifest:
    def __init__(self, family, seed):
        self.doc = {"tracecheck": 1, "family": family, "seed": seed, "params": {}, "nonce": os.environ.get("TRACECHECK_NONCE", ""),
                    "procs": [{"id": "p0", "pid": os.getpid(), "nspid": nspid(), "parent": None, "kind": "root",
                               "exe": os.readlink("/proc/self/exe"), "comm": open("/proc/self/comm").read().strip()}],
                    "accesses": [], "expect_run": {"attestation": "present", "complete_allowed": True, "must_report_attach_failure": False},
                    "hmac": None}

    def proc(self, pid_id, ns, kind, exe, comm, parent="p0"):
        self.doc["procs"].append({"id": pid_id, "pid": ns[-1], "nspid": ns, "parent": parent, "kind": kind, "exe": exe, "comm": comm})

    def access(self, op, path, digest=None, expect="record", note="", proc="p0"):
        try:
            st = os.stat(path)
            ino, dev, size = st.st_ino, st.st_dev, st.st_size
        except OSError:
            ino = dev = size = -1
        self.doc["accesses"].append({"proc": proc, "op": op, "path": path, "ino": ino, "dev": dev, "size": size, "digest": digest,
                                     "expect": expect, "dimension": "files", "gap_kinds": [], "note": note})

    def write(self):
        out = os.environ["TRACECHECK_MANIFEST"]
        tmp = out + ".tmp%d" % os.getpid()
        with open(tmp, "w") as f:
            json.dump(self.doc, f)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, out)


def cat_child(p):
    """Run the cat child; return (its NSpid list, the bytes it read). A child that failed exits this scenario: its
    header line can parse while its read did not happen, and that must not become a declared access."""
    r = subprocess.run([sys.executable, "-c", CAT_CHILD, p], capture_output=True)
    if r.returncode != 0:
        sys.exit(f"cat child failed ({r.returncode}): {r.stderr.decode(errors='replace')[-500:]}")
    head, _, data = r.stdout.partition(b"\n")
    return [int(x) for x in head.split()[1:]], data


def main():
    family, phase = sys.argv[1], sys.argv[2]
    seed = int(os.environ.get("TRACECHECK_SEED", "1"))
    sealed = os.environ.get("TRACECHECK_RANGE") == "sealed"
    work = os.environ.get("TRACECHECK_WORK", ".")
    rng = random.Random(seed)
    k = rng.randint(6, 20) if sealed else rng.randint(4, 10)
    d = os.path.join(work, "in")
    if phase == "prep":
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "index.tsv"), "w") as idx:
            for i in range(k):
                data = rng.randbytes(rng.randint(1, 1 << 16)) if i % 5 else b""
                with open(os.path.join(d, f"f{i:03d}"), "wb") as f:
                    f.write(data)
                idx.write(f"f{i:03d}\t{len(data)}\t{hashlib.sha256(data).hexdigest()}\n")
        return 0
    m = Manifest(family, seed)
    idx = os.path.join(d, "index.tsv")
    raw = open(idx, "rb").read()
    m.access("read", idx, hashlib.sha256(raw).hexdigest(), note="inputs index")
    names = [line.split("\t")[0] for line in raw.decode().splitlines()]
    for i, name in enumerate(names):
        p = os.path.join(d, name)
        mode = rng.randrange(5)
        if mode == 0:
            data = open(p, "rb").read()
            m.access("read", p, hashlib.sha256(data).hexdigest(), note="io.open().read()")
        elif mode == 1:
            fd = os.open(p, os.O_RDONLY)
            data = b""
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                data += chunk
            os.close(fd)
            m.access("read", p, hashlib.sha256(data).hexdigest(), note="os.open/os.read")
        elif mode == 2:
            q = p + ".copy"
            shutil.copyfile(p, q)
            m.access("read", p, hashlib.sha256(open(p, "rb").read()).hexdigest(), note="shutil.copyfile source (copy_file_range or sendfile inside CPython)")
            m.access("create", q, None, note="shutil.copyfile destination")
        elif mode == 3:
            # the child reports its own NSpid, then becomes /bin/cat (same pid): the read is declared under it
            ns, data = cat_child(p)
            cid = f"c{i}"
            m.proc(cid, ns, "exec", "/bin/cat", "cat")
            m.access("read", p, hashlib.sha256(data).hexdigest(), note="read by a subprocess exec'd as /bin/cat", proc=cid)
        else:
            with open(p, "r+b") as f:
                f.write(b"X" * 100)
                f.seek(0)
                data = f.read()
            m.access("write", p, None, note="r+b write")
            m.access("read", p, hashlib.sha256(data).hexdigest(), note="read back in the same open")
    m.doc["params"] = {"n_inputs": k, "runtime": "cpython"}
    m.write()
    return 0


if __name__ == "__main__":
    sys.exit(main())
