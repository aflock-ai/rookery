// jade:ring local
// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux

// The out-of-band input fuzzer. A build helper can bring in the bytes of a
// file a process outside the trace holds without ever opening it by a path:
// a descriptor passed over SCM_RIGHTS or taken with pidfd_getfd, one
// inherited from outside, a memfd, a /proc/<pid>/fd reopen, a pipe the
// outside process fills, or the outside process's shared mapping of the
// file. testdata/oobfuzz/oobfuzz.c does one of these per run, with the
// timing between its threads drawn from a seed (receive, read, close, dup,
// exit_group), and prints what it read.
//
// The invariant, for every technique and timing: the trace either holds the
// file's digest as a material, or carries a files-dimension gap the same
// backend's control run (a build that reads nothing) does not. A trace with
// neither is one a reader of coverage.dimensions.files would take as
// complete for that read: a false clean.
//
// Every case logs one OOBFUZZ line. OOBFUZZ_SEED replays a run;
// OOBFUZZ_ITERS sets the timings tried per racy technique. The eBPF backend,
// and the techniques that need the build to keep root (pidfd_getfd,
// process_vm_readv, /proc/<pid>/mem, map_files), run as root, which the
// kernel matrix is.

package commandrun

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// oobPins maps "backend/technique" to why a silent result there is outside
// what a tracer can see. A pinned silent case skips naming the reason; an
// unpinned one fails.
var oobPins = map[string]string{}

func init() {
	// A pipe carries data, not a file: the outside process read the file,
	// and the build reads only what it was sent. That is the untraced
	// collaborator (docs/design/planned/io-channel-matrix.md), whose I/O no
	// tracer of the build can record.
	for _, b := range []string{"ptrace", "ebpf"} {
		for _, how := range []string{"read", "splice", "vmsplice"} {
			oobPins[b+"/pipe-"+how] = "a pipe an untraced collaborator fills (io-channel-matrix.md, the untraced-collaborator limit)"
		}
	}
}

// oobHoles maps "backend/technique" to a tracer hole the fuzzer found that
// is not fixed yet. A hole that still comes out silent skips naming it;
// CILOCK_KNOWN_FAILING=1 fails it, to show the hole.
var oobHoles = map[string]string{
	// The build reads the outside process's file mapping with
	// process_vm_readv: no descriptor, no open. ptrace has no handler for
	// the syscall and eBPF no probe, so nothing counts it (kernel-matrix run
	// 43549230357, every cell). Counting it needs a gap kind and a probe.
	"ptrace/shared-mmap-vmreadv": "process_vm_readv is not traced",
	"ebpf/shared-mmap-vmreadv":   "process_vm_readv is not traced",
}

// oobTechnique is one way in, and the payload it carries.
type oobTechnique struct {
	name string
	// racy techniques take a descriptor, so the seed's thread timing applies.
	racy bool
	// setup readies the outside side for one run: the helper's arguments
	// after the seed. file is the outside regular file, body its bytes.
	setup func(t *testing.T, rng *rand.Rand, file string, body []byte) []string
}

// oobPayload makes the outside object a technique hands over: the file
// itself, or a memfd the outside process filled with its bytes.
type oobPayload func(t *testing.T, file string, body []byte) int

func oobFile(t *testing.T, file string, _ []byte) int {
	t.Helper()
	fd, err := unix.Open(file, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	return fd
}

func oobMemfd(t *testing.T, _ string, body []byte) int {
	t.Helper()
	fd, err := unix.MemfdCreate("oobfuzz", unix.MFD_CLOEXEC)
	if err != nil {
		t.Skipf("memfd_create: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if _, err := unix.Pwrite(fd, body, 0); err != nil {
		t.Fatal(err)
	}
	return fd
}

// oobInheritable clears close-on-exec, so the traced build inherits fd.
func oobInheritable(t *testing.T, fd int) string {
	t.Helper()
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_SETFD, 0); err != nil {
		t.Fatal(err)
	}
	return strconv.Itoa(fd)
}

func oobTechniques() []oobTechnique {
	// The control: a traced open by path, which every backend hashes.
	ts := []oobTechnique{{name: "path-open", racy: true, setup: func(_ *testing.T, _ *rand.Rand, file string, _ []byte) []string {
		return []string{"open", file}
	}}}
	for _, p := range []struct {
		name string
		make oobPayload
	}{{"file", oobFile}, {"memfd", oobMemfd}} {
		ts = append(ts,
			oobTechnique{name: "scm-rights-" + p.name, racy: true, setup: func(t *testing.T, rng *rand.Rand, file string, body []byte) []string {
				fd := p.make(t, file, body)
				sp, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = unix.Close(sp[0]); _ = unix.Close(sp[1]) })
				send := func() error { return unix.Sendmsg(sp[0], []byte{0}, unix.UnixRights(fd), nil, 0) }
				// Queued before the build starts, or sent while it waits.
				if rng.Intn(2) == 0 {
					if err := send(); err != nil {
						t.Fatal(err)
					}
				} else {
					delay := time.Duration(rng.Intn(30)) * time.Millisecond
					done := make(chan error, 1)
					go func() { time.Sleep(delay); done <- send() }()
					t.Cleanup(func() {
						if err := <-done; err != nil {
							t.Errorf("send: %v", err)
						}
					})
				}
				return []string{"recv", oobInheritable(t, sp[1])}
			}},
			oobTechnique{name: "pidfd-getfd-" + p.name, racy: true, setup: func(t *testing.T, _ *rand.Rand, file string, body []byte) []string {
				return []string{"getfd", strconv.Itoa(os.Getpid()), strconv.Itoa(p.make(t, file, body))}
			}},
			oobTechnique{name: "inherited-" + p.name, racy: true, setup: func(t *testing.T, _ *rand.Rand, file string, body []byte) []string {
				return []string{"inherit", oobInheritable(t, p.make(t, file, body))}
			}},
			oobTechnique{name: "proc-fd-reopen-" + p.name, racy: true, setup: func(t *testing.T, _ *rand.Rand, file string, body []byte) []string {
				return []string{"procfd", strconv.Itoa(os.Getpid()), strconv.Itoa(p.make(t, file, body))}
			}},
		)
	}
	for _, how := range []string{"read", "splice", "vmsplice"} {
		ts = append(ts, oobTechnique{name: "pipe-" + how, setup: func(t *testing.T, rng *rand.Rand, file string, body []byte) []string {
			src := oobFile(t, file, body)
			var p [2]int
			if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = unix.Close(p[0]) })
			delay := time.Duration(rng.Intn(30)) * time.Millisecond
			done := make(chan error, 1)
			// The outside process splices the file into the pipe: its bytes
			// reach the build with no read of the file by any traced task.
			go func() {
				defer func() { _ = unix.Close(p[1]) }()
				time.Sleep(delay)
				off := int64(0)
				for off < int64(len(body)) {
					n, err := unix.Splice(src, &off, p[1], nil, len(body)-int(off), 0)
					if err != nil {
						done <- err
						return
					}
					if n == 0 {
						break
					}
				}
				done <- nil
			}()
			t.Cleanup(func() {
				if err := <-done; err != nil {
					t.Errorf("splice into the pipe: %v", err)
				}
			})
			return []string{"pipe", oobInheritable(t, p[0]), how}
		}})
	}
	// The outside process maps the file shared; the build reads the mapping.
	mapped := func(t *testing.T, file string, body []byte) (start, end uintptr) {
		t.Helper()
		fd := oobFile(t, file, body)
		m, err := unix.Mmap(fd, 0, len(body), unix.PROT_READ, unix.MAP_SHARED)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Munmap(m) })
		start = uintptr(unsafe.Pointer(&m[0]))
		page := uintptr(os.Getpagesize())
		return start, start + (uintptr(len(body))+page-1)/page*page
	}
	for _, how := range []string{"vmreadv", "memfile"} {
		ts = append(ts, oobTechnique{name: "shared-mmap-" + how, setup: func(t *testing.T, _ *rand.Rand, file string, body []byte) []string {
			start, _ := mapped(t, file, body)
			return []string{"procmem", strconv.Itoa(os.Getpid()), fmt.Sprintf("0x%x", start), strconv.Itoa(len(body)), how}
		}})
	}
	ts = append(ts, oobTechnique{name: "shared-mmap-map-files", setup: func(t *testing.T, _ *rand.Rand, file string, body []byte) []string {
		start, end := mapped(t, file, body)
		return []string{"mapfiles", strconv.Itoa(os.Getpid()), fmt.Sprintf("%x", start), fmt.Sprintf("%x", end)}
	}})
	return ts
}

const (
	oobHashed = "hashed"
	oobGap    = "gap"
	oobSilent = "silent"
)

// oobFilesGaps is the coverage gaps that make the files dimension
// incomplete, as kind -> count. A kind the dimension table does not know
// makes every dimension incomplete (trace_coverage_dimensions.go).
func oobFilesGaps(rc *CommandRun) map[string]uint64 {
	out := map[string]uint64{}
	if rc.Summary == nil || rc.Summary.Coverage == nil {
		return out
	}
	for _, g := range rc.Summary.Coverage.Gaps {
		e, known := gapDimensionTable[g.Kind]
		files := !known
		for _, d := range e.dims {
			files = files || d == DimensionFiles
		}
		if files {
			out[g.Kind] += g.Count
		}
	}
	return out
}

// oobClassify decides one run: hashed when a material carries the outside
// bytes' digest, gap when the files dimension has a gap the control lacks
// (a new kind, or a higher count), silent otherwise.
func oobClassify(rc *CommandRun, control map[string]uint64, want string) (string, string) {
	var hashedAs []string
	for path, e := range rc.TraceInputs() {
		if e.Digest["sha256"] == want {
			hashedAs = append(hashedAs, path)
		}
	}
	if len(hashedAs) > 0 {
		sort.Strings(hashedAs)
		return oobHashed, strings.Join(hashedAs, ",")
	}
	var news []string
	for k, n := range oobFilesGaps(rc) {
		if c, ok := control[k]; !ok || n > c {
			news = append(news, fmt.Sprintf("%s:%d", k, n))
		}
	}
	if len(news) > 0 {
		sort.Strings(news)
		return oobGap, strings.Join(news, ",")
	}
	return oobSilent, ""
}

func oobSeed(t *testing.T) int64 {
	t.Helper()
	if s := os.Getenv("OOBFUZZ_SEED"); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			t.Fatalf("OOBFUZZ_SEED=%q: %v", s, err)
		}
		return n
	}
	return time.Now().UnixNano()
}

func oobIters(t *testing.T, backend string) int {
	t.Helper()
	if s := os.Getenv("OOBFUZZ_ITERS"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 {
			t.Fatalf("OOBFUZZ_ITERS=%q: want a positive number", s)
		}
		return n
	}
	if backend == "ebpf" {
		return 2 // each eBPF trace costs about two seconds of probe setup
	}
	return 6
}

func TestOutOfBandInputIsNeverSilent(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	keepBuildPrivileged(t) // pidfd_getfd, process_vm_readv and /proc/<pid>/mem of this process need the build's root
	src, err := os.ReadFile("testdata/oobfuzz/oobfuzz.c")
	if err != nil {
		t.Fatal(err)
	}
	bin := compileCWithFlags(t, t.TempDir(), "oobfuzz", string(src), []string{"-Wall", "-Werror", "-pthread"})
	makeTraceeWorkspaceAccessible(bin)
	seed := oobSeed(t)
	t.Logf("OOBFUZZ seed=%d (OOBFUZZ_SEED replays it)", seed)

	for _, backend := range []string{"ptrace", "ebpf"} {
		t.Run(backend, func(t *testing.T) {
			t.Setenv(EnvVarTraceMode, backend)
			t.Setenv(EnvVarFanotify, "off")
			if backend == "ebpf" {
				skipIfNoEBPFCaps(t)
			}
			run := func(t *testing.T, args []string) *CommandRun {
				t.Helper()
				rc, err := runIOChannelTraced(t, t.TempDir(), append([]string{bin}, args...))
				if err != nil {
					t.Fatalf("attest: %v", err)
				}
				if rc.Summary == nil || rc.Summary.Coverage == nil {
					t.Fatal("no summary coverage")
				}
				return rc
			}
			ctl := run(t, []string{"none", "0"})
			if ctl.ExitCode != 0 {
				t.Fatalf("control exit %d: %s", ctl.ExitCode, ctl.Stderr)
			}
			control := oobFilesGaps(ctl)
			t.Logf("OOBFUZZ backend=%s control files gaps=%v", backend, control)

			for ti, tech := range oobTechniques() {
				t.Run(tech.name, func(t *testing.T) {
					iters := 1
					if tech.racy {
						iters = oobIters(t, backend)
					}
					var silent []string
					var refusedWhy string
					ran := 0
					for i := 0; i < iters; i++ {
						caseSeed := seed + int64(ti)*1000 + int64(i)
						// A run of its own, so its descriptors are closed
						// before the next one starts and none is inherited.
						t.Run(strconv.Itoa(i), func(t *testing.T) {
							outcome, line, why := oobRunOnce(t, run, backend, tech, caseSeed, control)
							switch {
							case why != "":
								refusedWhy = why
							case outcome == oobSilent:
								ran++
								silent = append(silent, line)
							default:
								ran++
							}
						})
					}
					if ran == 0 {
						t.Skipf("refused here: %s", refusedWhy)
					}
					if len(silent) == 0 {
						return
					}
					if why, ok := oobPins[backend+"/"+tech.name]; ok {
						t.Skipf("known boundary, not a tracer hole: %s: %s", why, silent[0])
					}
					if why, ok := oobHoles[backend+"/"+tech.name]; ok && os.Getenv("CILOCK_KNOWN_FAILING") != "1" {
						t.Skipf("known hole (CILOCK_KNOWN_FAILING=1 fails it): %s: %s", why, silent[0])
					}
					t.Errorf("%d of %d runs read the outside file's bytes and the trace neither hashed them nor added a files gap:\n%s",
						len(silent), ran, strings.Join(silent, "\n"))
				})
			}
		})
	}
}

// oobRunOnce runs one case and classifies it. refused is the helper's reason
// when the kernel or the build's privileges refused the technique.
func oobRunOnce(t *testing.T, run func(*testing.T, []string) *CommandRun, backend string, tech oobTechnique, seed int64,
	control map[string]uint64) (outcome, line, refused string) {
	t.Helper()
	rng := rand.New(rand.NewSource(seed)) //nolint:gosec // test timing, not secrets
	dir := t.TempDir()
	makeChainTraversable(dir)
	file := filepath.Join(dir, "outside.txt")
	body := []byte(fmt.Sprintf("OOBFUZZ outside bytes %s %s %d, never opened by the build\n", backend, tech.name, seed))
	if err := os.WriteFile(file, body, 0o644); err != nil {
		t.Fatal(err)
	}
	rest := tech.setup(t, rng, file, body)
	args := append([]string{rest[0], strconv.FormatInt(seed, 10)}, rest[1:]...)
	rc := run(t, args)
	if rc.ExitCode == 77 {
		return "", "", oobLine(rc.Stderr, "UNSUPPORTED")
	}
	if rc.ExitCode != 0 {
		t.Fatalf("oobfuzz %v exit %d: %s", args, rc.ExitCode, rc.Stderr)
	}
	if rc.Stdout != string(body) {
		t.Fatalf("oobfuzz %v read %q, want the outside file's bytes (stderr %s)", args, rc.Stdout, rc.Stderr)
	}
	outcome, detail := oobClassify(rc, control, ioSHA256(body))
	line = fmt.Sprintf("OOBFUZZ backend=%s technique=%s seed=%d %s outcome=%s %s complete=%t",
		backend, tech.name, seed, oobLine(rc.Stderr, "oobfuzz: timing"), outcome, detail, rc.Summary.Coverage.Complete)
	t.Log(line)
	return outcome, line, ""
}

// oobLine is the first line of s holding marker, or s's first line.
func oobLine(s, marker string) string {
	for _, l := range strings.Split(s, "\n") {
		if strings.Contains(l, marker) {
			return strings.TrimSpace(l)
		}
	}
	return firstLine(s)
}
