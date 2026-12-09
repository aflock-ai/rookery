//go:build unix

// jade:ring local

package commandrun

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/evidenceindex"
)

// TestVerifierMemProfile measures peak RSS of each way of holding a large
// command-run companion, one fresh process per mode, on the machine it runs
// on. It runs only when selected by exactly that name
// (-run '^TestVerifierMemProfile$'); the ring never runs it. Numbers from a
// laptop are not results: run it on a Linux worker. It reads getrusage, so it
// builds only on unix (#25470: the windows/amd64 test compile refused it).
//
//	VB_PROCS sets one process count; the default runs 350000 and 700000 (about 98 and 196 MiB).
func TestVerifierMemProfile(t *testing.T) {
	if f := flag.Lookup("test.run"); f == nil || f.Value.String() != "^TestVerifierMemProfile$" {
		t.Skip("selected only by name")
	}
	sizes := []int{350000, 700000} // about 98 and 196 MiB of companion
	if v, err := strconv.Atoi(os.Getenv("VB_PROCS")); err == nil && v > 0 {
		sizes = []int{v}
	}
	for _, procs := range sizes {
		profileOneSize(t, procs)
	}
}

func profileOneSize(t *testing.T, procs int) {
	dir := t.TempDir()
	if k := os.Getenv("VB_KEEP"); k != "" {
		dir = k
	}
	rc := genRun(rand.New(rand.NewSource(1)), procs, true)
	rc.traceSplitThreshold = 1024
	if err := rc.splitTraceIfLarge(); err != nil || rc.traceOut == nil {
		t.Fatalf("split: %v", err)
	}
	skel, body := rc.traceOut.skeleton, rc.traceOut.body
	rc = nil
	if err := os.WriteFile(filepath.Join(dir, "skel.json"), skel, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "body.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("companion %.1f MiB, skeleton %d B, %d processes, GOOS=%s", float64(len(body))/(1<<20), len(skel), procs, runtime.GOOS)
	skel, body = nil, nil
	runtime.GC()
	for _, mode := range []string{"read", "typed", "lazy", "tape", "walk", "ctape", "cwalk"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestVerifierMemChild$", "-test.v")
		cmd.Env = append(os.Environ(), "VB_MODE="+mode, "VB_DIR="+dir)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Run(); err != nil {
			t.Fatalf("mode %s: %v\n%s", mode, err, out.String())
		}
		for _, line := range bytes.Split(out.Bytes(), []byte("\n")) {
			if bytes.HasPrefix(line, []byte("VBRESULT")) {
				t.Log(string(line))
			}
		}
	}
}

func TestVerifierMemChild(t *testing.T) {
	mode, dir := os.Getenv("VB_MODE"), os.Getenv("VB_DIR")
	if mode == "" {
		t.Skip("child of TestVerifierMemProfile")
	}
	skel, err := os.ReadFile(filepath.Join(dir, "skel.json"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(dir, "body.json"))
	if err != nil {
		t.Fatal(err)
	}
	d := newSkeletonDecoder()
	if err := json.Unmarshal(skel, d); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	var keep any
	var detail string
	switch mode {
	case "read":
	case "typed":
		run, err := d.HydrateTrace(body)
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(run)
		if err != nil {
			t.Fatal(err)
		}
		keep, detail = b, fmt.Sprintf("view=%d", len(b))
	case "lazy", "tape", "walk", "ctape", "cwalk":
		a, err := d.HydrateTraceLazy(body)
		if err != nil {
			t.Fatal(err)
		}
		keep = a
		v := a.(evidenceindex.Viewer)
		detail = fmt.Sprintf("view=%d", len(v.PolicyView()))
		if mode != "lazy" {
			var o evidenceindex.Options
			if mode == "ctape" || mode == "cwalk" {
				o.ChunkMinElems = 1024
			}
			in, err := evidenceindex.NewTapeInputFromViewWith(v, o)
			if err != nil {
				t.Fatal(err)
			}
			keep = in
			detail += fmt.Sprintf(" tape=%d", in.Tape().Bytes())
			if mode == "walk" || mode == "cwalk" {
				detail += fmt.Sprintf(" visited=%d", walkAll(t, in.Tape().Ref()))
			}
		}
	default:
		t.Fatalf("unknown mode %q", mode)
	}
	el := time.Since(start)
	rss := peakRSS()
	// What is retained once the mode's work is done and the garbage is gone:
	// the companion (body), the view, the tape. This is the live set a walk runs
	// inside; peakRSS above also holds construction transients and GC headroom.
	body = body[:len(body):len(body)]
	runtime.GC()
	var live runtime.MemStats
	runtime.ReadMemStats(&live)
	runtime.KeepAlive(body)
	runtime.KeepAlive(keep)
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fmt.Printf("VBRESULT mode=%-5s body=%dMiB peakRSS=%dMiB liveAfterGC=%dMiB totalAlloc=%dMiB time=%v %s\n",
		mode, len(body)>>20, rss>>20, live.HeapAlloc>>20, ms.TotalAlloc>>20, el.Round(time.Millisecond), detail)
	runtime.KeepAlive(keep)
}

// walkAll visits what Adobe's trace rules do: every process, every opened
// file with an indexed path lookup, and the interned tables by index.
func walkAll(t *testing.T, root evidenceindex.Ref) int {
	paths, _ := root.Field("paths")
	digests, _ := root.Field("digests")
	procs, ok := root.Field("processes")
	if !ok {
		t.Fatal("no processes")
	}
	n := 0
	procs.Each(func(_ int, p evidenceindex.Ref) bool {
		if e, ok := p.Field("execPathId"); ok {
			if id, ok := e.Int64(); ok && id >= 0 {
				if pr, ok := paths.Index(int(id)); ok {
					_, _ = pr.Text()
				}
			}
		}
		if of, ok := p.Field("openedFiles"); ok {
			of.Each(func(_ int, f evidenceindex.Ref) bool {
				if pid, ok := f.Field("pathId"); ok {
					if id, ok := pid.Int64(); ok {
						if pr, ok := paths.Index(int(id)); ok {
							_, _ = pr.Text()
						}
					}
				}
				if did, ok := f.Field("digestId"); ok {
					if id, ok := did.Int64(); ok {
						_, _ = digests.Index(int(id))
					}
				}
				n++
				return true
			})
		}
		return true
	})
	return n
}

// TestVerifierLazyAllocProfile writes an alloc_space profile of HydrateTraceLazy
// over a VB_DIR companion made by TestVerifierMemProfile (VB_KEEP=1 keeps it).
func TestVerifierLazyAllocProfile(t *testing.T) {
	dir, out := os.Getenv("VB_DIR"), os.Getenv("VB_PROF")
	if dir == "" || out == "" {
		t.Skip("needs VB_DIR and VB_PROF")
	}
	skel, _ := os.ReadFile(filepath.Join(dir, "skel.json"))
	body, _ := os.ReadFile(filepath.Join(dir, "body.json"))
	d := newSkeletonDecoder()
	if err := json.Unmarshal(skel, d); err != nil {
		t.Fatal(err)
	}
	runtime.MemProfileRate = 4096
	if _, err := d.HydrateTraceLazy(body); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := pprof.Lookup("allocs").WriteTo(f, 0); err != nil {
		t.Fatal(err)
	}
}

// peakRSS is the process's high-water resident set in bytes. On Linux it reads
// VmHWM, not getrusage: a child's ru_maxrss is seeded with the parent's RSS at
// fork and survives exec, which made every mode read as large as the parent.
func peakRSS() int64 {
	if b, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if rest, ok := strings.CutPrefix(line, "VmHWM:"); ok {
				if kb, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(rest), " kB"), 10, 64); err == nil {
					return kb << 10
				}
			}
		}
	}
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	if runtime.GOOS == "darwin" {
		return int64(ru.Maxrss)
	}
	return int64(ru.Maxrss) << 10
}
