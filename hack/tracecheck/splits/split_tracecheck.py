#!/usr/bin/env python3
"""split_tracecheck.py dev|sealed SALT_HEX|- W1_LIST USED_GROUPS OUT.json [BUILDS_OUT.list]

Freezes a tracecheck split: one seed per (family, i) and, for real builds, a stratified list of W1 case pairs.
Deterministic from (split name, salt, family table, W1 list, used groups).

  dev     seed(family, i) = int64 of sha256("tracecheck-dev:" + family + ":" + i)[:8]; builds = v40.list verbatim
          (passed as W1_LIST; USED_GROUPS is ignored).
  sealed  seed(family, i) = int64 of sha256(salt || family || ":" || i)[:8]; builds = PAIR_QUOTA pairs per stratum,
          whole pairs (case and case-ctl), chosen by rank sha256(salt || group) within each stratum among W1 groups
          not in USED_GROUPS (v40 + h40). The salt lives only on hz-01.

A family's instance count differs between the splits on purpose, and the generator widens parameter ranges when
TRACECHECK_RANGE=sealed. Undisclosed sealed families are appended on hz-01 by hand and are not in this table.
"""
import hashlib
import json
import sys

# family -> (dev count, sealed count)
FAMILIES = {
    "open-family": (12, 14), "libc-matrix": (6, 7), "io-uring": (4, 5), "file-handle": (3, 4),
    "proc-shapes": (10, 12), "rw-identity": (10, 12), "paths": (8, 9), "content": (4, 5),
    "attach-races": (4, 5), "clocks": (2, 3),
    "open-storm": (4, 5), "cpu-saturated": (2, 3), "neighbours": (3, 4), "memory-pressure": (3, 4),
    "consumer-stall": (4, 5), "long-build": (1, 1), "fork-storm": (3, 4), "exec-chain": (3, 4),
    "mounts-ns": (5, 6), "filesystems": (5, 6), "security": (4, 5), "container": (12, 16),
    # unsealed by Cole 2026-10-30 (6/6 FAIL on main, false completeness); sealed coverage continues under an
    # undisclosed replacement family in sealed_extra.json, so the sealed count here is 0
    "exec-indirect": (6, 0),
    # DEV shapes for the sealed swap-identity class (a name kept while the file behind it changes); the sealed
    # family stays undisclosed in sealed_extra.json
    "swap-identity": (6, 0),
    # a file replaced or truncated during an open-time hash, outside the workspace and scratch (hash-once marks)
    "hash-replace": (2, 0),
}
# pairs per stratum (a pair = case + case-ctl); v40 has exactly these.
PAIR_QUOTA = {"debian-fresh": 1, "w1-Packagist": 2, "w1-cachefix": 7, "w1-gem": 2, "w1-maven": 2, "w1-npm": 3, "w1-pypi": 3}


def seed_for(split, salt, family, i):
    if split == "dev":
        h = hashlib.sha256(f"tracecheck-dev:{family}:{i}".encode()).digest()
    else:
        h = hashlib.sha256(salt + family.encode() + b":" + str(i).encode()).digest()
    return int.from_bytes(h[:8], "big") & 0x7FFFFFFFFFFFFFFF


def stratum(path):
    return path.rstrip("/").split("/")[-2]


def group(path):
    p = path.rstrip("/")
    return p[:-4] if p.endswith("-ctl") else p


def sealed_builds(salt, w1, used):
    by_stratum = {}
    for p in w1:
        g = group(p)
        if g in used:
            continue
        by_stratum.setdefault(stratum(p), {}).setdefault(g, set()).add(p)
    out = []
    for s, quota in sorted(PAIR_QUOTA.items()):
        groups = by_stratum.get(s, {})
        pairs = [g for g, members in groups.items() if len(members) == 2]
        ranked = sorted(pairs, key=lambda g: hashlib.sha256(salt + g.encode()).hexdigest())
        if len(ranked) < quota:
            raise SystemExit(f"stratum {s}: {len(ranked)} eligible pairs < quota {quota}")
        for g in ranked[:quota]:
            out.extend(sorted(groups[g]))
    return out


def main():
    split, salt_hex, w1_list, used_groups, out_json = sys.argv[1:6]
    builds_out = sys.argv[6] if len(sys.argv) > 6 else None
    salt = bytes.fromhex(salt_hex) if salt_hex != "-" else b""
    if split == "sealed" and len(salt) < 32:
        raise SystemExit("sealed needs a salt of >= 32 bytes")
    w1 = [l.strip() for l in open(w1_list) if l.strip()]
    cases = []
    for fam, (ndev, nsealed) in FAMILIES.items():
        n = ndev if split == "dev" else nsealed
        for i in range(n):
            cases.append({"id": f"{split}/{fam}/{i:04d}", "family": fam, "seed": seed_for(split, salt, fam, i)})
    if split == "dev":
        builds = w1
    else:
        used = {group(l.strip()) for l in open(used_groups) if l.strip()}
        builds = sealed_builds(salt, w1, used)
    doc = {"tracecheck_split": 1, "split": split, "range": split, "families": {f: (c[0] if split == "dev" else c[1]) for f, c in FAMILIES.items()},
           "cases": cases, "builds": builds}
    json.dump(doc, open(out_json, "w"), indent=1, sort_keys=True)
    if builds_out:
        open(builds_out, "w").write("\n".join(builds) + "\n")
    print(f"{split}: {len(cases)} scenario cases, {len(builds)} builds -> {out_json}")


if __name__ == "__main__":
    main()
