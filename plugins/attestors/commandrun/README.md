# command-run attestor

Trace-based build attestation. Captures every file, syscall, fork,
and exec a wrapped command performs so a verifier can prove what
the command actually did — not what the caller claims it did.

## Version status

| Version | Status | Predicate URI |
|---|---|---|
| **v0.2** | producer (current) | `https://aflock.ai/attestations/command-run/v0.2` |
| v0.1 | verify-only (legacy) | `https://aflock.ai/attestations/command-run/v0.1` |
| v0.3 | skeleton (large traces only) | `https://aflock.ai/attestations/command-run/v0.3` |

`cilock run --attestations command-run` always selects the v0.2
producer. When the trace exceeds `DefaultTraceSplitThreshold` (4 MiB) the
collection carries a small v0.3 skeleton instead, with the full v0.2
document in a companion envelope bound by its sha256 (see
`trace_sidecar.go`). Verifiers handed a v0.1 envelope route through `LegacyDecoder`
(registry name `command-run-v0.1`) automatically — see `legacy.go`.

## v0.2 — what changed from v0.1

The semantic content is the same; the wire format is reshaped.

### 1. Interned tables (the size win)

v0.1 stored every file path, comm, and digest inline per-process. A
`cilock` build with 100 compile workers each touching the same 200
glibc headers produced ~50 KB of duplicate path strings.

v0.2 promotes paths, digests, and comms to top-level interned arrays;
per-process records hold integer ids.

**Measured: 76.8% size reduction on a 100-process synthetic workload**
(see `TestV02_SmallerThan_V01`). Plan target was ≥50%. The interning
includes paths, digests, comms, and cmdlines — the four most-redundant
strings on real builds where compile workers share long argument lists.

```jsonc
{
  "_meta": {...},
  "summary": {...},
  "digests": [
    { "sha256": "abc...", "src": "trace-readtap" },
    { "sha256": "def...", "src": "fs-verity" }
  ],
  "paths": ["/usr/include/stdio.h", "/home/user/main.c"],
  "comms": ["gcc", "cc1", "ld"],
  "cmdlines": ["gcc -O0 -o hello hello.c"],
  "processes": [
    {
      "processid": 1234,
      "commId": 1,
      "cmdlineId": 0,
      "openedFiles": [{ "pathId": 0, "digestId": 0 }, { "pathId": 1, "digestId": 1, "dev": 64769, "ino": 282478 }]
    }
  ]
}
```

An `openedFiles` entry may carry `dev` and `ino`: the device and inode the
digest was hashed from, as the tracer observed them. They come as a pair or
not at all. Both are absent when the tracer saw no identity, and both are left
off when either is 0 (absent on the wire) or above 2^53-1, which a reader decoding JSON numbers as
float64 cannot hold exactly. The pair is an observation; whether a later write
to that inode under another name matters is the policy's call.

### 2. _meta block first

`_meta` is the leading top-level key. Operators and AI agents reading
a small prefix learn the document's shape, capture mode, trace
backend, and cardinality of every interned table without parsing the
rest:

```jsonc
"_meta": {
  "version": "v0.2",
  "captureMode": "trace",
  "traceBackend": "ebpf",
  "counts": {
    "processes": 100,
    "uniquePaths": 50,
    "uniqueDigests": 50,
    "uniqueComms": 3,
    "materials": 47,
    "intermediates": 2,
    "products": 1,
    "cacheArtifacts": 3
  }
}
```

### 3. Future-compatible shape

A future version could drop the inlined `digests[]` table entirely, with
digest references resolving against material/product attestations' merkle
trees (this is not what v0.3 is; v0.3 is the large-trace skeleton above).
The v0.2 schema is shaped for that without reshape: digests are already their own top-level section, and no digest
*data* appears in per-process records (only ids).

### 4. Locked design decision — no consolidation (2026-05-24)

command-run v0.2 **does NOT** include top-level `materials[]` /
`products[]` / `intermediates[]` / `cacheArtifacts[]` sections. The
material and product attestors remain the canonical, policy-actionable
surface in the attestation Collection. command-run carries data the
aggregated views can't: per-process granularity, timestamps, TOCTOU
divergence (same path, different digests across processes).

Why this decision:
- Adding those sections to command-run would duplicate the path→digest
  data that material/product attestors already store in the Collection.
- Material/product attestors are TINY today — they're aggregated subject
  views, not redundant trace data. No consolidation size win to capture.
- Every existing cilock policy with `materialsFrom: ["material"]` and
  `artifactsFrom: ["product"]` keeps working unchanged.

What about intermediates and cacheArtifacts? They stay command-run-only
as event-stream-derived metadata. Informational, not policy-actionable.
Policies that want to gate on cache writes need a new attestor type —
deferred until a specific use case demands it.

The decision is pinned by `v2_policy_compat_test.go`:
- `TestPolicyCompat_MaterialerInterface_StaysIntact` fires if anyone
  makes `*CommandRun` implement `attestation.Materialer` (the
  consolidation route). The test message includes a migration checklist
  that must run BEFORE the consolidation lands.
- `TestPolicyCompat_V01V02_ProduceIdenticalMaterialsView` verifies the
  policy data invariant: regardless of which command-run wire format
  is used, the material attestor's `Materials()` returns the same data.

### 5. Backwards compat

Every v0.1 attestation already in production keeps validating:

- `LegacyDecoder` (registry name `command-run-v0.1`) parses the v0.1
  predicate body.
- `Subjects()` synthesizes per-file subjects so policy-engine BFS
  matches by digest the same way it did against v0.1.
- `Attest()` refuses with `errLegacyDecodeOnly` so an accidental
  producer-mode invocation fails loudly. Only the v0.2 attestor
  produces new envelopes.

### What v0.2 does NOT yet include (deferred to follow-up commits)

| Feature | Why deferred |
|---|---|
| Column-packed events arrays (top-level `events[]` with delta-encoded timestamps + integer opcodes) | Schema supports adding without reshape; size win is already met by interning alone |
| Two-pass byte-offset section index (`_meta.sections` with exact ranges) | AI-traversal quality feature, not a size feature |
| `envDigests[]` interning | Same shape as `digests[]`; small win, follow-up |

## The program record (every run)

`program` names the file `argv[0]` started: the absolute path the exec's own
lookup resolved, the real path read back from the descriptor that was hashed,
the sha256 and size of the whole file, its identity and format, and an
`executionBinding` that is always emitted and, in this release, always
`unverified`. It is written on every run, traced or not, on every platform,
with no flag. The only absence of a digest is a program cilock cannot read,
and `unresolved` then says why. `checkout.relation` is `unknown` until the
containment lane lands. Design: `docs/design/command-program-pinning.md`
(lane P1a). Code: `program_record.go`, the per-OS readbacks in
`program_platform_*.go`, and the settle-and-bracket read in `file_hashing.go`,
shared with the Linux tracers. The field is additive: an older decoder ignores
it, and the predicate type stays `command-run/v0.2`.

## Trace attestor improvements (all versions)

Beyond the schema change, the trace attestor itself has gained
significant capability:

### Files the build deletes are not products

`TraceOutputs` leaves out every written path the file system finds gone at
export: the build created (or overwrote) it and removed it before it ended, so
it is a temp file, not an output (Cole, 2026-11-13). The file system decides,
never a name and never the order of events, so the rule is the same for Go's
`$WORK`, `cc`'s `/tmp/ccXXXX`, a temp file renamed into place (its temp name is
gone, the final name stays), a path deleted and written again (it stays), and a
build that then fails. Only "not found" and "not a directory" count as gone; a
path that cannot be statted for another reason stays listed.

The drop is counted, never silent: `summary.diagnostics.productsDeletedBeforeEnd`
(all of them), `productsDeletedObserved` (the trace also recorded the unlink,
rmdir of a directory above, or rename away), `productsDeletedPreexisting`
(existed before the command ran), and `productsDeletedPaths` (the first 32,
sorted). Both backends already record the removals (ptrace at the exit stop,
eBPF through `fentry/security_path_*`); the file system is the authority and
the records say how many drops the trace could explain. The fields are
additive and omitted at zero, so a trace without them reads as before.

### eBPF tracer (V1.4 + V2)

- **Openat-time path-hash**: the hasher pool opens
  `/proc/<pid>/fd/<fd>` and hashes the bytes. On fast-exiting
  toolchain processes the tracee can close the fd before the
  hasher gets there — those failures land in `UnhashedOpens` with
  a reason rather than as nil-digest holes. A parallel fd-capture pool between dispatcher and hasher (so
  capture happens before the tracee exits) narrows that race.
  Read-tap is permanently off: fanotify (synchronous, zero-drop) is
  the authoritative materials source, and the openat-time path-hash
  is the fallback when fanotify is unavailable (see
  `tracing_linux.go`).
- **4-way file classification**: materials (read), intermediates
  (read + written), products (written, not read), cacheArtifacts
  (written to a known cache path) — populated from a single trace,
  no separate walk needed.
- **80 default cache patterns** covering Go, Python, Node, Rust,
  Java/Gradle, C/C++, Docker, Bazel, OS temp dirs. User-extensible
  via `--cache-add-pattern` / `--cache-allow-pattern`.
- **Process-tree visibility**: `tp_btf/sched_process_fork` and
  `fentry/wake_up_new_task` carry fork lineage in task storage;
  `raw_tracepoint/sched_process_fork` keeps the pid set. All read the
  child's kernel-global pid; a clone return probe would read the
  caller's namespace pid, which names a host task in a container. Only
  an event whose task carries the lineage bit is proven the build's; no
  pid-number match proves anything, so every other event is recorded
  flagged `descentUnproven` and left out of the materials and products
  (gap `processes-group-only`). Closes the deep-fork-chain gap where
  `gcc → collect2 → ld` linker output binaries went missing from
  the product set.
- **Syscall coverage** (kprobes + kretprobes where relevant):
  openat, openat2, read, pread64, write, pwrite64, close, execve,
  renameat (V2 — was missing), renameat2, unlinkat, fchmodat,
  socket, connect, bind, ptrace, mount, mprotect, prctl, setsid,
  setns, init_module, finit_module, clone, clone3,
  dup2, dup3.
- **mmap-write synthesis**: `gcc`/`ld` write output via mmap, so
  `sys_write` never fires. V2 synthesizes a write event when
  `openat(O_WRONLY|O_CREAT|O_TRUNC|O_APPEND)` fires, ensuring
  products are still captured.
- **Relative-path resolution**: cc1/javac/Go-linker open files
  with relative paths under `AT_FDCWD`. V2 resolves them via
  `/proc/<pid>/cwd` at event-arrival time so the digest path is
  absolute regardless of tracee lifetime.

### Adversarial test coverage

Each test pins a specific weakness as a regression catch
(`tracing_weakness_test.go`):

- `TestWeakness_ForkChain_DeepWatchPropagation` — 4-deep
  fork-and-exec chain; asserts leaf openat captured with correct
  digest.
- `TestWeakness_DirectSyscall_Bypass` — inline-asm openat/read
  bypassing libc entirely. Proves the kprobe is at the kernel
  boundary, not at libc; an LD_PRELOAD-style userspace hook
  bypass cannot evade.
- `TestWeakness_WriteOnlyFd_NotHashedAsRead` — pins V1 fix that
  write-only fds aren't path-hashed as fake reads.
- `TestWeakness_PtraceAttempt_Captured` — pins SECURITY-event
  detection. A malicious tracee probing for debugger inhibition
  leaves the same ptrace fingerprint.

### Cross-language regression suite

`cross_lang_e2e_linux_test.go` drives REAL compiles in each language
under the eBPF tracer and asserts the 4-way classification:

| Language | Status |
|---|---|
| C++ (`g++` direct) | ✅ stable |
| Go (`go build` with module-local cache) | ✅ stable |
| C single-file (`cc` direct) | ⏭️ skipped — Phase 8 dispatcher race |
| C multi-file (`make`) | ⏭️ skipped — same race |
| Java | scaffolded with `t.Skip` on missing javac |
| Rust | scaffolded with `t.Skip` on missing cargo |
| Python (`pip install`) | scaffolded |
| Node (`npm install`) | scaffolded |

## Known limitations + Phase 8 work

The trace attestor today is reliable for compiled-language builds
that don't hit the deep dispatcher race documented in
`tracing_phase8_blockers_test.go`. Specifically:

- **~50% flake on deep fork chains** under sustained run (TestPhase8Blocker_ForkChainStability).
  Fix is the canonical-patterns rewrite — Tetragon-style hereditary
  fork insertion via `kprobe/wake_up_new_task` + `BPF_MAP_TYPE_TASK_STORAGE`
  for the watched bit.
- **0/100 children captured under hyper-fork load** (TestPhase8Blocker_HyperForkPool).
  Kretprobe slot pool (4096 default) exhausts. Same canonical-patterns
  rewrite fixes it.
- **mmap reads invisible**. Fixed via `fentry/security_file_open`
  (BPF-LSM, allowlists `bpf_d_path` for canonical absolute paths).
- **JVM classpath scanning** floods the ringbuf. Sharded consumer
  pool is the planned mitigation.

Tests pinning each weakness live in
`tracing_phase8_blockers_test.go`, gated by `CILOCK_KNOWN_FAILING=1`.

## Files in this package

| File | Purpose |
|---|---|
| `commandrun.go` | v0.1 producer + CommandRun struct |
| `v2_marshal.go` | v0.2 wire-format emitter (this file's focus) |
| `legacy.go` | v0.1 verify-only decoder |
| `program_record.go` | the program record: lookup, real path, whole-file digest, the exec-target guard |
| `program_platform_*.go` | per-OS descriptor path readback, identity facts, cilock's own wrappers |
| `file_hashing.go` | open-once, settle, fstat, hash, fstat, compare; used by the program record and the tracers |
| `tracing_linux.go` | trace-mode entry point (eBPF / ptrace selector) |
| `tracing_ebpf_linux.go` | eBPF userspace dispatcher |
| `tracing_linux_test.go` | ptrace path tests |
| `tracing_ebpf_e2e_linux_test.go` | eBPF e2e tests |
| `tracing_weakness_test.go` | Phase 3 weakness-pinning tests |
| `tracing_phase8_blockers_test.go` | failing tests for Phase 8 canonical rewrite |
| `cross_lang_e2e_linux_test.go` | Phase 2 cross-language regression suite |
| `v2_marshal_test.go` | schema invariants (size, shape, dedup, legacy round-trip) |
| `ebpf/openat_consumer.go` | BPF program loader + decoder |
| `ebpf/bpf/openat_kprobe.bpf.c` | BPF source (kprobes, kretprobes, raw_tp, ringbuf) |
| `LEARNINGS.md` | working log of design decisions + cross-language findings |
