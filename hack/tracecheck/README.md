# tracecheck: self-verifying correctness harness for cilock's eBPF tracer

Design and contract: `vulnhash-exp/tracecomp/HARNESS-tbharn.md` (lane tbharn, 2026-10-29), which lives outside this
repository. This directory is the code; the sealed split lives only on hz-01.

## The property

NO SILENT LOSS. Every file access a scenario program makes is either recorded in the trace (path, digest where it
read content, attributed to the right process) or covered by a counted gap in the right coverage dimension
(`summary.coverage.dimensions.{files,exec,network}`; gap kind to dimension map in `dims.json`, the Dimensions.lean
table). A dimension that claims `complete: true` while an access in it is missing is a FALSE_COMPLETE. Event counts
are never compared; everything is per distinct (process, op, path).

Per access: RECORDED, MISATTRIBUTED, WRONG_DIGEST, GAP_COVERED, SILENT_LOSS, UNOBSERVED (informational).
Per case: PASS (all recorded), PASS_GAP (gaps in the right dimension), FAIL (any silent loss, misattribution, wrong
digest, false completeness claim, bad lineage, or a run-level expectation missed), ERROR (harness problem).

## How a case runs

1. `scenarios/bin/<variant>/scen <family> prep` (untraced) builds the inputs under `$TRACECHECK_WORK/in`, writes
   `in/index.tsv` (name, size, sha256) and optionally `.need` (actors the harness must start outside the trace:
   `outside-writer`, `pre-attach-child`).
2. `cilock run --trace --capture-mode trace:ebpf ... -- scen <family> run` performs the accesses, hashing the bytes
   it actually read, and writes the manifest (`manifest.h`). Children write `$TRACECHECK_MANIFEST.<id>` fragments.
3. The runner merges the fragments, checks the nonce the program copied from `$TRACECHECK_NONCE`, signs the manifest
   (HMAC-SHA256 keyed by the nonce; `manifest.py`), decodes the DSSE envelope and scores it (`oracle.py`).

Every parameter derives from `$TRACECHECK_SEED`; `$TRACECHECK_RANGE=sealed` widens ranges. Seeds come from
`splits/dev.json` (`splits/split_tracecheck.py`); SEALED seeds come from a salt that never leaves hz-01.

## Commands (run as root on a Linux host with eBPF; never on a laptop)

```
python3 tracecheck.py build                                    # scenarios/bin/{glibc-dynamic,glibc-static,musl-static,musl-dynamic,ia32}/scen
python3 tracecheck.py run --case dev/open-family/0000 --cilock BIN --out DIR [--variant V] [--keep-work]
python3 tracecheck.py split --split dev --cilock BIN --out RUNS [--family F ...] [--variant V ...] [--column NAME]
python3 tracecheck.py report RUNS [--json out.json]            # family × column: PASS / PASS_GAP / FAIL, SILENT_LOSS, FALSE_COMPLETE
python3 tracecheck.py ci --cilock BIN --out DIR [--baseline rows.json]   # the <=10 min DEV subset
python3 tracecheck.py score --manifest M --trace att.json
```

Prerequisites on any host that runs the harness (and on hz-01 for the sealed scorer): `gcc`, `musl-tools`
(`musl-gcc`), `gcc-multilib` (`-m32`), `python3` >= 3.10, `openssl`; root for eBPF. `sealed/score_sealed_hz01.sh`
checks them and exits 5 when one is missing, 6 when the harness fails to build, 7 when no case ran; it never prints
a zero table for those. musl builds add `-idirafter /usr/include` for the
`linux/*.h` uapi headers musl does not ship.

## Decisions taken while building (flagged for review)

- The HMAC is applied by the runner after merging child fragments, not by the C program: the program proves it ran
  in this run by copying the nonce; the signature binds the merged document. Keeps sha256-of-content in C and
  HMAC in one place.
- `fileOps.{writes,renames,deletes}` entries carry inline paths (`commandrun.go:749` FileWrite.Path), not interned
  ids; `openedFiles` use `pathId`/`digestId`. The oracle indexes both.
- Path comparison is pinned to the tracer's wire form: `oracle.cilock_path` is a port of
  `subtrees/rookery/plugins/attestors/commandrun/path_encoding.go` `sanitizePath` (invalid bytes as `\xHH`,
  uppercase; every backslash doubled whenever the path has one; valid backslash-free UTF-8 unchanged), tested
  against that file's own vectors. A change to path_encoding.go changes the oracle in the same PR.
- Completeness is judged per dimension (`coverage.dimensions`), because the top-level `complete` is false on every
  trace today (the standing `network-paths-unobserved` gap).
- A mutating op found only under `openedFiles` (e.g. an O_TMPFILE create) counts as RECORDED under the right pid.
- Threads report under the root process (cilock keys processes by tgid).
- `exec` accesses are scored against the process's own exec record (`processes[].execPathId` and its program/exe
  digest), never against `openedFiles`: a process exec'd under a name that does not identify the image (e.g.
  `/dev/fd/N`) is WRONG_PATH; an exec with the right name and no digest is WRONG_DIGEST unless an exec-dimension
  gap (`execs-undigested`, `exec-digest-unbound`, `images-unhashed`) covers it.
- Pids are matched at one NSpid level: the runner's own pid-namespace depth (`run["pid_level"]`, the namespace
  cilock and so the trace live in); without it, the level at which the most manifest processes appear in the trace,
  and a tie matches nothing. A pid number from another namespace never attributes an access.
- A gap the trace lists under a dimension dims.json does not map it to covers nothing there.
- A process the trace never saw draws on an exec-dimension gap's capacity like an access does, and an access keeps
  its own dimension for the completeness check even when the exec dimension covered it.
- `exec-indirect` (memfd `execveat(AT_EMPTY_PATH)`, dirfd-relative `execveat`, `ld.so <binary>`) was a sealed
  family until Cole unsealed it on 2026-10-30 (hz-01 ledger line `unseal`); the sealed split keeps an
  undisclosed successor.

## Host safety

- The `clocks` family steps CLOCK_REALTIME. It runs ONLY inside a kernel VM (`TRACECHECK_IN_VM=1`, set by the
  kernel-matrix runner); on a host the runner skips it and the program never calls settimeofday. A time namespace
  is not enough (it does not cover CLOCK_REALTIME). Stepping a shared host's clock breaks TLS, signing timestamps,
  timers and logs for every other tenant (vhclimb, 2026-10-29: the two DEV clocks cases did run on mint-x86-2
  before this rule; the clock was stepped back 10 s and forward 10 s each time and was in sync afterwards).
- cilock never overwrites evidence, so a re-run (`--rerun-errors`, `--force-family`) goes to a fresh `-rN` dir and
  the old verdict is marked `superseded` (ignored by `report`).

## Layout

`manifest.py` schema/HMAC/merge, `oracle.py` decode + score + aggregate, `tracecheck.py` runner (layout and
condition registries for `containers/` and `load/`), `scenarios/` C program + build matrix, `splits/` DEV split and
the split tool, `dims.json`, `test_*.py` beside the modules they test (stdlib unittest, run by the local ring as `python3 -B ./test_x.py`; fixtures under `tests/fixtures/`).
