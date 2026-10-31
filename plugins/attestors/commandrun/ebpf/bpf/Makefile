# BPF object build pipeline for cilock's eBPF tracer.
#
# THE COMMITTED openat_kprobe.bpf.o IS A GENERATED ARTIFACT.
#   - It is go:embed'd at runtime by ../openat_consumer.go.
#   - We check it in so consumers don't need clang+libbpf-dev at build time.
#   - It is regenerated and byte-verified in CI (the bpf-build job: `make
#     bpf-build` then `git diff --exit-code` on the .o). If you edit
#     openat_kprobe.bpf.c, run `make bpf-build` to regenerate the committed
#     .o the SAME way CI verifies it — otherwise CI fails on drift.
#
# ONE COMMITTED OBJECT PER ARCH, EACH FROM A COMMITTED HEADER.
#   openat_kprobe.bpf.o      arm64, built against ./vmlinux.h (arm64 BTF dump)
#   openat_kprobe_x86.bpf.o  x86,   built against ./x86/vmlinux.h (x86_64 BTF dump)
#   The Go package embeds the object for GOARCH (bpf_object_*.go). Each is
#   byte-identical wherever it is built: `-target bpf` codegen is host-arch
#   independent, and the only arch inputs are the -D__TARGET_ARCH_* define and
#   which committed header is on the include path.
#
#   Until 2026-10-12 only the arm64 object was committed, on the theory that
#   amd64 hosts rebuild against their own kernel at load time
#   (../rebuild_linux.go). Measured on an x86 Ubuntu 24.04 / 7.0 kernel host,
#   that theory failed twice: without clang the rebuild cannot run, and with
#   clang the source did not compile against 7.0's BTF (const f_path). Either
#   way an amd64 host silently fell back to ptrace, the ~2x slower tracer. The
#   x86 object removes the toolchain dependency and the per-run compile; the
#   runtime rebuild stays as the fallback for a kernel the object cannot load on.
#
#   The source includes <vmlinux.h> (angle brackets) so -I alone selects the
#   header; a quoted include would always find ./vmlinux.h (arm64) first.
#
# Build requirements:
#   - clang 14+ (we use 18 in CI)
#   - libbpf-dev (for bpf/bpf_helpers.h etc.); ships the headers under the
#     default /usr/include/bpf, so no multiarch -I is needed.
#   - bpftool + linux-headers ONLY to refresh vmlinux.h (the `vmlinux` target).
#
# Reproducibility:
#   - vmlinux.h is generated from a kernel's BTF and checked in. Different
#     kernels yield byte-different vmlinux.h files, so we do NOT re-dump it in
#     the canonical build — the committed header is the fixed input. Regenerate
#     it only on an intentional kernel-BTF refresh (and re-run `make bpf-build`).
#   - -ffile-prefix-map / -fdebug-compilation-dir force the embedded DWARF
#     comp-dir and source filename to a relative "." so no absolute build path
#     (e.g. a developer's /home or /Users tree) is ever baked into the object.
#     The only path string in the object is "openat_kprobe.bpf.c".

CLANG ?= clang
BPF_TARGET ?= bpf

# Canonical flags shared by both committed objects. Host-arch independent:
# each object adds only its -D__TARGET_ARCH_* and its header directory
# (libbpf-dev installs bpf_helpers.h on the default search path). This is
# byte-reproducible across amd64/arm64 build hosts and is exactly what the CI
# bpf-build gate verifies.
CFLAGS ?= \
	-g -O2 -Wall -Werror \
	-target $(BPF_TARGET) \
	-ffile-prefix-map=$(CURDIR)=. \
	-fdebug-compilation-dir=.

OBJ := openat_kprobe.bpf.o
OBJ_X86 := openat_kprobe_x86.bpf.o
# The test-only x86 object: CILOCK_BORN_TEST_HOLD widens a born-ledger birth's
# window for TestBornLedger_PendingBirthVouchesForNothing, which loads it by
# path. Nothing embeds it; the kernel matrix (x86 only) runs the test.
OBJ_X86_HOLD := openat_kprobe_x86_born_hold.bpf.o
OBJS := $(OBJ) $(OBJ_X86) $(OBJ_X86_HOLD)
SRC := openat_kprobe.bpf.c

.PHONY: all bpf-build clean vmlinux vmlinux-x86

all: $(OBJS)

# bpf-build: regenerate the committed canonical artifact. This is the local
# entrypoint a contributor runs after editing openat_kprobe.bpf.c, and it is
# byte-identical to what CI rebuilds and diffs. `-B` forces a rebuild even when
# make thinks the .o is up to date, so the committed bytes are always refreshed.
bpf-build:
	$(MAKE) -B $(OBJS)

# -mcpu=v3 on arm64 only: kname_fence's load barrier is an atomic fetch-add,
# and clang emits BPF_FETCH only for v3 (#14230). The x86 object needs no
# barrier (TSO) and keeps the default codegen. rebuild_linux.go and
# scripts/bpf-lint.sh pass the same flag on arm64.
$(OBJ): $(SRC) vmlinux.h
	$(CLANG) $(CFLAGS) -D__TARGET_ARCH_arm64 -mcpu=v3 -I. -c $< -o $@

# -isystem, not -I: the 7.0 x86 dump carries empty forward declarations
# ("struct ns_tree;") that -Wall -Werror rejects in a regular header. As a
# system header its warnings are suppressed while -Werror still gates our
# source, the same rule the runtime rebuild applies (../rebuild_linux.go).
$(OBJ_X86): $(SRC) x86/vmlinux.h
	$(CLANG) $(CFLAGS) -D__TARGET_ARCH_x86 -isystem x86 -c $< -o $@

$(OBJ_X86_HOLD): $(SRC) x86/vmlinux.h
	$(CLANG) $(CFLAGS) -D__TARGET_ARCH_x86 -DCILOCK_BORN_TEST_HOLD -isystem x86 -c $< -o $@

# Regenerate a header from the host kernel's BTF. Only do this on an
# intentional refresh — different kernels produce byte-different files, and the
# host arch must match the header (vmlinux on an arm64 host, vmlinux-x86 on an
# x86_64 host). After refreshing, re-run `make bpf-build`.
#
# x86/vmlinux.h is REDUCED (min_vmlinux.py): only the types openat_kprobe.bpf.c
# uses. Regenerated 2026-10-22 (#14821, the send probe needs struct socket and
# the IPv6 peer) from a 6.8.0-139-generic Ubuntu 24.04 x86_64 host's BTF,
# passed to min_vmlinux.py as --btf on an arm64 build host; the 2026-10-12
# original came from 7.0.0-1014-aws. About 2,800 lines instead of 150,000, so
# a change to it is a diff a reviewer can read. Every field access is a CO-RE
# relocation resolved against the running kernel at load, so nothing outside
# those types matters. A change to the program that names a new kernel type
# needs the header regenerated; the compile fails until it is.
vmlinux:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

vmlinux-x86:
	python3 min_vmlinux.py --arch x86 --out x86/vmlinux.h

clean:
	rm -f $(OBJS)
