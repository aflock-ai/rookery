#!/usr/bin/env python3
# Copyright 2026 The Rookery Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Write a minimal vmlinux.h: only the kernel types openat_kprobe.bpf.c uses.

A full `bpftool btf dump` is about 170,000 lines. Committed, it is a diff no
reviewer (human or model) can read, and nothing in it but the types the program
names matters: every field access is a CO-RE relocation, resolved against the
running kernel's BTF at load. So the committed header is reduced to exactly
those types:

  1. dump the host's full BTF to a temporary header;
  2. compile the program, plus a small anchor that names the types the program
     uses outside CO-RE (typedefs and enums bpf_helpers.h needs), against it;
  3. `bpftool gen min_core_btf` keeps only the types those two objects relocate
     against, and `bpftool btf dump` turns that back into C;
  4. append the anonymous uapi enums (BPF_ANY and friends), which have no name
     an anchor could reference, copied verbatim from the full dump.

Run on a host of the target architecture with clang, bpftool and kernel BTF:

    python3 min_vmlinux.py --arch x86 --out x86/vmlinux.h

The bpf-object check then rebuilds the object from the committed header in its
pinned container, so a header that does not compile the program fails there.
"""
import argparse
import pathlib
import re
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent

# Types the program (or bpf_helpers.h) names outside a CO-RE field access:
# a type-existence relocation on each makes min_core_btf keep its definition.
ANCHOR_TYPES = ["__u8", "__s32", "__s64", "__wsum", "size_t", "bool"]

# Enums the program uses by constant (map types in SEC(".maps") definitions).
# min_core_btf keeps a type, not every value of it, so each is copied whole
# from the full dump, replacing whatever the reduced dump has for it.
NAMED_ENUMS = ["bpf_map_type"]

# Anonymous uapi enums: no type name to anchor, so their blocks are copied from
# the full dump, found by a constant each one defines.
ANON_ENUM_CONSTANTS = ["BPF_ANY", "BPF_LOCAL_STORAGE_GET_F_CREATE", "BPF_F_NO_PREALLOC"]

CFLAGS = ["-g", "-O2", "-Wall", "-Werror", "-target", "bpf"]


def run(cmd, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if r.returncode != 0:
        sys.exit(f"{' '.join(map(str, cmd))} failed:\n{r.stderr}")
    return r.stdout


def anchor_source():
    lines = ["#include <vmlinux.h>", "#include <bpf/bpf_helpers.h>", "#include <bpf/bpf_core_read.h>",
             "char LICENSE[] SEC(\"license\") = \"GPL\";", "SEC(\"tp_btf/sched_switch\")",
             "int anchor(void *ctx)", "{", "    int n = 0;"]
    lines += [f"    n += bpf_core_type_exists({t});" for t in ANCHOR_TYPES]
    lines += ["    return n;", "}"]
    return "\n".join(lines) + "\n"


def anonymous_enum_blocks(full_header):
    """The `enum { ... };` blocks in full_header that define each wanted constant."""
    blocks = []
    for m in re.finditer(r"^enum \{\n(.*?)^\};\n", full_header, flags=re.S | re.M):
        body = m.group(1)
        if any(re.search(rf"^\s+{c} = ", body, flags=re.M) for c in ANON_ENUM_CONSTANTS) and m.group(0) not in blocks:
            blocks.append(m.group(0))
    found = {c for c in ANON_ENUM_CONSTANTS for b in blocks if re.search(rf"^\s+{c} = ", b, flags=re.M)}
    if found != set(ANON_ENUM_CONSTANTS):
        sys.exit(f"no anonymous enum defines {sorted(set(ANON_ENUM_CONSTANTS) - found)} in the full dump")
    return blocks


def named_enum_blocks(full_header, reduced):
    """Each NAMED_ENUMS definition from full_header, and reduced with any copy of it removed."""
    blocks = []
    for name in NAMED_ENUMS:
        pat = rf"^enum {name} \{{\n.*?^\}};\n"
        m = re.search(pat, full_header, flags=re.S | re.M)
        if not m:
            sys.exit(f"enum {name} not in the full dump")
        blocks.append(m.group(0))
        reduced = re.sub(pat, "", reduced, flags=re.S | re.M)
    return blocks, reduced


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--arch", required=True, choices=["x86", "arm64"])
    ap.add_argument("--out", required=True)
    ap.add_argument("--btf", default="/sys/kernel/btf/vmlinux")
    args = ap.parse_args()
    target = f"-D__TARGET_ARCH_{args.arch}"
    with tempfile.TemporaryDirectory() as td:
        t = pathlib.Path(td)
        (t / "full").mkdir()
        full = run(["bpftool", "btf", "dump", "file", args.btf, "format", "c"])
        (t / "full" / "vmlinux.h").write_text(full)
        (t / "anchor.bpf.c").write_text(anchor_source())
        objs = []
        for src, obj in ((HERE / "openat_kprobe.bpf.c", t / "prog.o"), (t / "anchor.bpf.c", t / "anchor.o")):
            run(["clang", *CFLAGS, target, "-isystem", str(t / "full"), "-c", str(src), "-o", str(obj)])
            objs.append(str(obj))
        run(["bpftool", "gen", "min_core_btf", args.btf, str(t / "min.btf"), *objs])
        reduced = run(["bpftool", "btf", "dump", "file", str(t / "min.btf"), "format", "c"])
        named, reduced = named_enum_blocks(full, reduced)
        extra = "".join(named) + "".join(anonymous_enum_blocks(full))
        guard = "#endif /* __VMLINUX_H__ */"
        if guard not in reduced:
            sys.exit("unexpected bpftool dump layout: no include guard to insert before")
        note = ("/* Reduced by min_vmlinux.py from this host's BTF to the types openat_kprobe.bpf.c\n"
                " * uses; the enums it uses by constant are copied whole from the full dump. */\n\n")
        out = reduced.replace(guard, "/* enums used by constant, copied whole */\n" + extra + "\n" + guard, 1)
        pathlib.Path(args.out).write_text(note + out)
        # The reduced header must compile the program, or it is not a header for it.
        (t / "check").mkdir()
        (t / "check" / "vmlinux.h").write_text(note + out)
        run(["clang", *CFLAGS, target, "-isystem", str(t / "check"), "-c", str(HERE / "openat_kprobe.bpf.c"),
             "-o", str(t / "check.o")])
    print(f"{args.out}: {len((note + out).splitlines())} lines (full dump: {len(full.splitlines())})")


if __name__ == "__main__":
    main()
