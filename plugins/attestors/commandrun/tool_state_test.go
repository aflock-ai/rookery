// jade:ring local
// Copyright 2026 TestifySec, Inc.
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

package commandrun

import (
	"crypto"
	"encoding/json"
	"runtime"
	"slices"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// Every Go build left 1,015-1,243 opens-unhashed, all of them the go
// command's telemetry counters (tracerbench cmplt, 2026-11-02): files every
// Go tool maps shared and rewrites, which no digest can bind to what one
// process read. cilock cannot tell the real toolchain from a program the
// build ships at the same path, so it exempts none of them (Cole,
// 2026-11-03): each stays in opens-unhashed, and is named in
// summary.toolStateOpens with the opener's digest and the mapping evidence,
// for a policy that pins the toolchain to admit
// (attestation/policy/tool_state_gate_test.go).

var toolStateEnv = []string{"HOME=/home/b", "PATH=/usr/bin"}

// goCompile is where the go command runs its tools from: $GOROOT/pkg/tool/<goos>_<goarch>.
const (
	goCompile = "/usr/local/go/pkg/tool/linux_amd64/compile"
	rustCargo = "/root/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/cargo"
	goSHA     = "1111111111111111111111111111111111111111111111111111111111111111"
)

const sharedMmapReason = "fanotify-authoritative: eBPF openat content hash skipped (fanotify holds the digest)"

// unhashed is opens by the go toolchain's compile of files it also mapped
// shared and writable, the way a counter is kept; unhashedBy names the
// program; readOnly opens map nothing.
func unhashed(paths ...string) []ProcessInfo { return unhashedBy(goCompile, paths...) }

func unhashedBy(program string, paths ...string) []ProcessInfo { return opens(program, true, paths...) }

func readOnly(program string, paths ...string) []ProcessInfo { return opens(program, false, paths...) }

func opens(program string, mapped bool, paths ...string) []ProcessInfo {
	p := ProcessInfo{Program: program, mappedInodes: map[fileID]struct{}{}, openOrder: map[string][]openOrder{}, ExeDigestSource: "mapped-image",
		ExeDigest: cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: goSHA}}
	for i, path := range paths {
		// The open carries the ledger's generation, the mapping the inode's:
		// they differ, and only dev and ino identify the file.
		id := fileID{dev: 2049, ino: uint64(100 + i), gen: 7}
		p.UnhashedOpens = append(p.UnhashedOpens, UnhashedOpen{Path: path, Reason: sharedMmapReason, writer: writerSnapshot{id: id}})
		// A counter is opened O_RDWR and mapped; an input is opened read-only.
		p.openOrder[path] = append(p.openOrder[path], openOrder{read: true, write: mapped})
		if mapped {
			p.mappedInodes[fileID{dev: id.dev, ino: id.ino, gen: 99}] = struct{}{}
		}
	}
	return []ProcessInfo{p}
}

func filesOf(procs []ProcessInfo) DimensionCoverage {
	total, _, _ := countUnhashedOpens(procs)
	c := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF, Fanotify: fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{UnhashedOpensTotal: total, OpenWitnessAttached: true}})
	return c.Dimensions.Files
}

// The counters are named, with what a policy needs, and are still the gap:
// cilock alone never makes files complete on them.
func TestToolState_GoTelemetryCountersAreNamedAndStayTheGap(t *testing.T) {
	procs := unhashed(
		"/home/b/.config/go/telemetry/local/compile@go1.27.3-go1.27.3-linux-amd64-2026-11-02.v1.count",
		"/home/b/.config/go/telemetry/local/compile@go1.27.3-go1.27.3-linux-amd64-2026-11-03.v1.count", // the next day's file
	)
	entries := collectToolStateOpens(procs, toolStateRules(toolStateEnv))
	if len(entries) != 2 || toolStateOpenCount(entries) != 2 {
		t.Fatalf("entries %+v, want 2 opens named", entries)
	}
	e := entries[0]
	if e.Kind != "go-telemetry" || e.Opener != goCompile || e.Dev != 2049 || e.Ino != 100 || !e.MappedSharedWritable || !e.EveryOpenWritable ||
		e.OpenerDigest[cryptoutil.DigestValue{Hash: crypto.SHA256}] != goSHA || e.OpenerDigestSource != "exe:mapped-image" {
		t.Fatalf("entry %+v does not carry the opener, its digest and the mapping", e)
	}
	if procs[0].UnhashedOpens[0].Reason != sharedMmapReason {
		t.Fatalf("the open's reason changed: %q", procs[0].UnhashedOpens[0].Reason)
	}
	if f := filesOf(procs); f.Complete || !slices.Contains(f.Gaps, GapOpensUnhashed) {
		t.Fatalf("files complete=%v gaps=%v: cilock alone must keep opens-unhashed", f.Complete, f.Gaps)
	}
}

// One entry per file and opener: a counter many processes keep is one
// entry with the count of opens it stands for.
func TestToolState_EntriesGroupByFileAndOpener(t *testing.T) {
	path := "/home/b/.config/go/telemetry/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"
	procs := append(unhashed(path), unhashed(path)...)
	procs = append(procs, unhashedBy("/opt/go/pkg/tool/linux_amd64/compile", path)...)
	entries := collectToolStateOpens(procs, toolStateRules(toolStateEnv))
	if len(entries) != 2 || entries[0].Count != 2 || entries[1].Count != 1 {
		t.Fatalf("entries %+v, want /usr/local/go compile x2 and /opt/go compile x1", entries)
	}
}

// A process the tracer could not digest is named with no digest, which no
// pin can match.
func TestToolState_OpenerWithNoDigestIsNamedWithout(t *testing.T) {
	procs := unhashed("/home/b/.config/go/telemetry/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count")
	procs[0].ExeDigest, procs[0].ExeDigestSource = nil, ""
	e := collectToolStateOpens(procs, toolStateRules(toolStateEnv))
	if len(e) != 1 || len(e[0].OpenerDigest) != 0 || e[0].OpenerDigestSource != "" {
		t.Fatalf("entries %+v", e)
	}
}

// The adversarial side: anything else is not named, and stays the gap.
func TestToolState_AnythingElseIsNotNamed(t *testing.T) {
	for _, path := range []string{
		"/home/b/.config/myapp/state.count",                                                              // shared-mmap written, not listed
		"/home/b/.config/go/telemetry/mode",                                                              // telemetry dir, not a counter
		"/home/b/.config/go/telemetry/upload/report.json",                                                // telemetry dir, not a counter
		"/home/b/.config/go/telemetry-x/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count", // sibling of the dir
		"/home/b/.cargo/registry/index/x/.package-cache",                                                 // a name, not cargo's own file
		"/home/b/.cargo/.package-cache.bak",                                                              // a name resembling it
		"/work/src/.global-cache",                                                                        // a cargo name in the tree
		"/home/b/.config/go/telemetry/local/../../../x.count",                                            // escapes by ..
		"/home/b/.config/go/telemetry/local/state.count",                                                 // the counter dir, not a counter's name
		"/home/b/.config/go/telemetry/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count",         // beside local
		"/home/b/.config/go/telemetry/local/x/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count", // under local
		"/home/b/.config/go/telemetry/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v2.count",   // another format
		"/home/b/.config/go/telemetry/local/compile-go1.27.4-linux-amd64-2026-12-09.v1.count",            // no program@
		"/home/b/.config/go/telemetry/local/compile@x-2026-12-09.v1.count",                               // no versions, goos or goarch
		"/home/b/.config/go/telemetry/local/compile@go1.27.4-go1.27.5-linux-amd64-2026-12-09.v1.count",   // a tool of another release
		"/home/b/.config/go/telemetry/local/link@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count",      // another program's counter
		"/home/b/.cargo/.package-cache",                                                                  // cargo's lock: not on the list
		"/home/b/.cargo/.global-cache",                                                                   // cargo's last-use db: not on the list
	} {
		for _, prog := range []string{goCompile, rustCargo} {
			procs := unhashedBy(prog, path)
			if e := collectToolStateOpens(procs, toolStateRules(toolStateEnv)); len(e) != 0 {
				t.Errorf("%s opened by %s was named tool state: %+v", path, prog, e)
			}
			if f := filesOf(procs); f.Complete || !slices.Contains(f.Gaps, GapOpensUnhashed) {
				t.Errorf("%s: files complete=%v gaps=%v, want opens-unhashed", path, f.Complete, f.Gaps)
			}
		}
	}
}

func TestToolState_TelemetryDirFollowsTheBuildsEnvironment(t *testing.T) {
	for _, tc := range []struct {
		env  []string
		path string
	}{
		{[]string{"HOME=/home/b", "GOTELEMETRYDIR=/var/tele"}, "/var/tele/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"},
		{[]string{"HOME=/home/b", "XDG_CONFIG_HOME=/cfg"}, "/cfg/go/telemetry/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"},
	} {
		if e := collectToolStateOpens(unhashed(tc.path), toolStateRules(tc.env)); len(e) != 1 {
			t.Errorf("%s (env %v) not named go telemetry", tc.path, tc.env)
		}
	}
	// No HOME and nothing else set: no directory, nothing is named.
	if e := collectToolStateOpens(unhashed("/.config/go/telemetry/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"), toolStateRules([]string{"PATH=/usr/bin"})); len(e) != 0 {
		t.Error("a telemetry path was named with no HOME to place it")
	}
}

// Pseudo-filesystem and build-written opens keep their own kind.
func TestToolState_LeavesOtherKindsAlone(t *testing.T) {
	procs := unhashed("/home/b/.config/go/telemetry/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count")
	procs[0].UnhashedOpens[0].Reason = reasonBuildWritten + ": fanotify-authoritative: x"
	if e := collectToolStateOpens(procs, toolStateRules(toolStateEnv)); len(e) != 0 {
		t.Fatalf("a build-written open was named tool state")
	}
}

// Only a counter the toolchain's own program keeps, by mapping that file
// shared and writable, is named. A genuine compiler reading a .count input
// (-importcfg, -embedcfg) maps nothing. Being named admits nothing: a
// program at a toolchain path is still only a path, and the policy's
// digest pin decides.
func TestToolState_OnlyACounterTheToolchainKeepsIsNamed(t *testing.T) {
	env := []string{"HOME=/home/b", "GOTELEMETRYDIR=/work"}
	for _, tc := range []struct {
		name  string
		procs []ProcessInfo
		want  int
	}{
		{"compile keeps its counter", unhashedBy(goCompile, "/work/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"), 1},
		{"go keeps its counter", unhashedBy("/usr/local/go/bin/go", "/work/local/go@go1.27.4-go1.27.4-"+runtime.GOOS+"-"+runtime.GOARCH+"-2026-12-09.v1.count"), 1},
		{"an arm64 compile keeps its counter", unhashedBy("/usr/local/go/pkg/tool/linux_arm64/compile", "/work/local/compile@go1.27.4-go1.27.4-linux-arm64-2026-12-09.v1.count"), 1},
		// The counter's goos and goarch are the opener's: a tool's from its
		// pkg/tool/<goos>_<goarch>/ dir, the go command's the host's.
		{"compile keeps another goos's counter", unhashedBy(goCompile, "/work/local/compile@go1.27.4-go1.27.4-darwin-amd64-2026-12-09.v1.count"), 0},
		{"compile keeps another goarch's counter", unhashedBy(goCompile, "/work/local/compile@go1.27.4-go1.27.4-linux-arm64-2026-12-09.v1.count"), 0},
		{"compile keeps a counter of goos and goarch swapped", unhashedBy("/usr/local/go/pkg/tool/amd64_linux/compile", "/work/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"), 0},
		{"compile in a pkg/tool dir with no goarch", unhashedBy("/usr/local/go/pkg/tool/linux/compile", "/work/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"), 0},
		{"go keeps another platform's counter", unhashedBy("/usr/local/go/bin/go", "/work/local/go@go1.27.4-go1.27.4-plan9-mips-2026-12-09.v1.count"), 0},
		{"link keeps its counter", unhashedBy("/usr/local/go/pkg/tool/linux_amd64/link", "/work/local/link@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"), 1},
		{"a devel toolchain's counter", unhashedBy(goCompile, "/work/local/compile@devel-devel-linux-amd64-2026-12-09.v1.count"), 1},
		{"a release candidate's counter", unhashedBy(goCompile, "/work/local/compile@go1.28rc1-go1.28rc1-linux-amd64-2026-12-09.v1.count"), 1},
		{"compile reads a .count input", readOnly(goCompile, "/work/input.count"), 0},
		{"go reads a .count input", readOnly("/usr/local/go/bin/go", "/work/local/go@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"), 0},
		{"python", unhashedBy("/usr/bin/python3", "/work/input.count"), 0},
		{"a build program", unhashedBy("/work/gen", "/work/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"), 0},
		{"compile outside pkg/tool", unhashedBy("/work/build/compile", "/work/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"), 0},
		{"pkg/tool one level short", unhashedBy("/work/pkg/tool/compile", "/work/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"), 0},
		{"cargo", unhashedBy(rustCargo, "/work/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"), 0},
		{"program unknown", unhashedBy("", "/work/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"), 0},
	} {
		if e := collectToolStateOpens(tc.procs, toolStateRules(env)); len(e) != tc.want {
			t.Errorf("%s: named %d, want %d", tc.name, len(e), tc.want)
		}
	}
	for _, tc := range []struct {
		name         string
		mapped, open fileID
	}{
		{"another inode", fileID{dev: 2049, ino: 101}, fileID{dev: 2049, ino: 100}},
		{"another device", fileID{dev: 2050, ino: 100}, fileID{dev: 2049, ino: 100}},
		{"open inode unknown", fileID{}, fileID{}},
	} {
		p := ProcessInfo{Program: goCompile, mappedInodes: map[fileID]struct{}{tc.mapped: {}},
			openOrder:     map[string][]openOrder{"/work/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count": {{read: true, write: true}}},
			UnhashedOpens: []UnhashedOpen{{Path: "/work/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count", Reason: sharedMmapReason, writer: writerSnapshot{id: tc.open}}}}
		if e := collectToolStateOpens([]ProcessInfo{p}, toolStateRules(env)); len(e) != 0 {
			t.Errorf("%s: named tool state", tc.name)
		}
	}
}

// The policy reads summary.toolStateOpens[].{kind,mappedSharedWritable,
// everyOpenWritable,count,openerDigest.sha256}, summary.coverage.dimensions.files.gaps and
// summary.diagnostics.unhashedOpensTotal from the predicate. Hold those
// names on the wire.
func TestToolState_WireNamesThePolicyReads(t *testing.T) {
	procs := unhashed("/home/b/.config/go/telemetry/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count")
	entries := collectToolStateOpens(procs, toolStateRules(toolStateEnv))
	total, _, _ := countUnhashedOpens(procs)
	d := TraceDiagnostics{UnhashedOpensTotal: total, UnhashedOpensToolState: toolStateOpenCount(entries), OpenWitnessAttached: true}
	cov := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF, Fanotify: fanotifyOutcome{State: fanotifyActive}, Diagnostics: d})
	b, err := json.Marshal(&CommandRun{Summary: &TraceSummary{Diagnostics: d, Coverage: cov, ToolStateOpens: entries}})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Summary struct {
			Coverage struct {
				Dimensions struct {
					Files struct {
						Gaps []string `json:"gaps"`
					} `json:"files"`
				} `json:"dimensions"`
			} `json:"coverage"`
			Diagnostics struct {
				Total     uint64 `json:"unhashedOpensTotal"`
				ToolState uint64 `json:"unhashedOpensToolState"`
			} `json:"diagnostics"`
			ToolStateOpens []struct {
				Kind   string            `json:"kind"`
				Mapped bool              `json:"mappedSharedWritable"`
				Every  bool              `json:"everyOpenWritable"`
				Count  uint64            `json:"count"`
				Digest map[string]string `json:"openerDigest"`
			} `json:"toolStateOpens"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	s := got.Summary
	if !slices.Contains(s.Coverage.Dimensions.Files.Gaps, GapOpensUnhashed) || s.Diagnostics.Total != 1 || s.Diagnostics.ToolState != 1 ||
		len(s.ToolStateOpens) != 1 || s.ToolStateOpens[0].Kind != "go-telemetry" || !s.ToolStateOpens[0].Mapped || !s.ToolStateOpens[0].Every ||
		s.ToolStateOpens[0].Count != 1 || s.ToolStateOpens[0].Digest["sha256"] != goSHA {
		t.Fatalf("wire: %s", b)
	}
}

// Codex round 4: the pinned compiler keeps its own counter mapped, and is
// also told to read that live counter as input (-embedcfg). The mapping is
// real, so the mapping alone would name the read. The input read opens the
// file read-only, the counter upkeep O_RDWR: a process that opened the path
// read-only even once is not named, and its open stays the gap.
func TestToolState_ThePinnedCompilerEmbeddingItsMappedCounterIsNotNamed(t *testing.T) {
	path := "/home/b/.config/go/telemetry/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"
	procs := unhashed(path)
	procs[0].openOrder[path] = append(procs[0].openOrder[path], openOrder{read: true}) // os.ReadFile for -embedcfg
	if e := collectToolStateOpens(procs, toolStateRules(toolStateEnv)); len(e) != 0 {
		t.Fatalf("a read-only open of a mapped counter was named tool state: %+v", e)
	}
	if f := filesOf(procs); f.Complete || !slices.Contains(f.Gaps, GapOpensUnhashed) {
		t.Fatalf("files complete=%v gaps=%v", f.Complete, f.Gaps)
	}
	// No open recorded, by the eBPF tracer or as a ptrace read event,
	// proves no write access either.
	procs = unhashed(path)
	procs[0].openOrder = nil
	if e := collectToolStateOpens(procs, toolStateRules(toolStateEnv)); len(e) != 0 {
		t.Fatalf("an open with no recorded access was named tool state: %+v", e)
	}
}

// ptraceKept is a ptrace process record of one path: the open hashed
// (OpenedFiles), its read events, and the files the process mapped shared and
// writable (handleMapExit).
func ptraceKept(program, path string, reads []ReadEvent, mapped ...fileID) ProcessInfo {
	p := ProcessInfo{Program: program, OpenedFiles: map[string]cryptoutil.DigestSet{path: {cryptoutil.DigestValue{Hash: crypto.SHA256}: "aa"}},
		ReadEvents: reads, mappedInodes: map[fileID]struct{}{}, ExeDigestSource: "mapped-image",
		ExeDigest: cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: goSHA}}
	for _, m := range mapped {
		p.mappedInodes[m] = struct{}{}
	}
	return p
}

// #25497: under ptrace a counter open is hashed at the open. The record is
// taken back into opens-unhashed, and named, only when every read event of
// the path by the process asked for write access and reached the one inode
// the process mapped shared and writable. Anything else keeps its digest.
func TestToolState_PtraceUnhashesOnlyAKeptCounter(t *testing.T) {
	const path = "/home/b/.config/go/telemetry/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"
	const state = "/home/b/.config/go/telemetry/local/state.count"
	ino := fileID{dev: 2049, ino: 100}
	rw := func(p string, seq uint64, id fileID) ReadEvent {
		return ReadEvent{Seq: seq, Path: p, Dev: id.dev, Ino: id.ino, Write: true}
	}
	for _, tc := range []struct {
		name string
		p    ProcessInfo
		want bool
	}{
		{"kept", ptraceKept(goCompile, path, []ReadEvent{rw(path, 1, ino)}, ino), true},
		{"kept, reopened read-write", ptraceKept(goCompile, path, []ReadEvent{rw(path, 1, ino), rw(path, 2, ino)}, ino), true},
		{"no read event", ptraceKept(goCompile, path, nil, ino), false},
		{"a read-only open too", ptraceKept(goCompile, path, []ReadEvent{rw(path, 1, ino), {Seq: 2, Path: path, Dev: ino.dev, Ino: ino.ino}}, ino), false},
		{"another inode mapped", ptraceKept(goCompile, path, []ReadEvent{rw(path, 1, ino)}, fileID{dev: 2049, ino: 101}), false},
		{"nothing mapped", ptraceKept(goCompile, path, []ReadEvent{rw(path, 1, ino)}), false},
		{"inode unknown", ptraceKept(goCompile, path, []ReadEvent{rw(path, 1, fileID{})}, fileID{}), false},
		{"two inodes at the path, one mapped", ptraceKept(goCompile, path, []ReadEvent{rw(path, 1, ino), rw(path, 2, fileID{dev: 2049, ino: 101})}, ino), false},
		{"not the toolchain", ptraceKept("/work/bin/compile", path, []ReadEvent{rw(path, 1, ino)}, ino), false},
		{"not a counter's name", ptraceKept(goCompile, state, []ReadEvent{rw(state, 1, ino)}, ino), false},
	} {
		procs := []ProcessInfo{tc.p}
		p := &procs[0]
		target := path
		if _, ok := p.OpenedFiles[target]; !ok {
			target = state
		}
		unhashToolStateReads(procs, toolStateRules(toolStateEnv))
		entries := collectToolStateOpens(procs, toolStateRules(toolStateEnv))
		// The digest ptrace took stays on record either way; only whether it
		// is a material changes.
		if p.OpenedFiles[target] == nil {
			t.Errorf("%s: the open-time digest left the process record", tc.name)
		}
		_, material := (&CommandRun{Processes: procs}).TraceInputs()[target]
		if !tc.want {
			if !material || len(p.UnhashedOpens) != 0 || len(entries) != 0 {
				t.Errorf("%s: material=%v unhashed=%+v named=%+v, want a material and nothing named", tc.name, material, p.UnhashedOpens, entries)
			}
			continue
		}
		if material {
			t.Errorf("%s: kept tool state is a material", tc.name)
		}
		// Count is unhashed entries, one per process and path, however many
		// opens the process made.
		if len(p.UnhashedOpens) != 1 || p.UnhashedOpens[0].Path != target || len(entries) != 1 ||
			entries[0].Dev != ino.dev || entries[0].Ino != ino.ino || entries[0].Count != 1 {
			t.Errorf("%s: unhashed=%+v named=%+v, want the open unhashed and named once", tc.name, p.UnhashedOpens, entries)
		}
		// cilock exempts nothing: the open is the opens-unhashed gap.
		if f := filesOf(procs); f.Complete || !slices.Contains(f.Gaps, GapOpensUnhashed) {
			t.Errorf("%s: files complete=%v gaps=%v", tc.name, f.Complete, f.Gaps)
		}
	}
}

// The unhashed opens a process gains come in path order, not the order Go
// happens to walk OpenedFiles in, so two runs sign the same list.
func TestToolState_PtraceUnhashedOpensAreInPathOrder(t *testing.T) {
	const dir = "/home/b/.config/go/telemetry/local/"
	names := []string{"compile@go1.27.4-go1.27.4-linux-amd64-2026-12-07.v1.count", "compile@go1.27.4-go1.27.4-linux-amd64-2026-12-08.v1.count",
		"compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"}
	for range 20 {
		p := ProcessInfo{Program: goCompile, OpenedFiles: map[string]cryptoutil.DigestSet{}, mappedInodes: map[fileID]struct{}{}}
		for i, n := range names {
			id := fileID{dev: 2049, ino: uint64(100 + i)}
			p.OpenedFiles[dir+n] = cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: "aa"}
			p.ReadEvents = append(p.ReadEvents, ReadEvent{Seq: uint64(i + 1), Path: dir + n, Dev: id.dev, Ino: id.ino, Write: true})
			p.mappedInodes[id] = struct{}{}
		}
		procs := []ProcessInfo{p}
		unhashToolStateReads(procs, toolStateRules(toolStateEnv))
		got := make([]string, 0, len(procs[0].UnhashedOpens))
		for _, u := range procs[0].UnhashedOpens {
			got = append(got, u.Path[len(dir):])
		}
		if !slices.Equal(got, names) {
			t.Fatalf("unhashed opens %v, want %v", got, names)
		}
	}
}

// The ptrace evidence a named open stands on is the inode it names: read
// events of one file and a mapping of another prove nothing about either.
// The entry carries the toolchain-kept reason, so only the inode comparison
// in everyOpenWritable can refuse it.
func TestToolState_PtraceReadsOfAnotherInodeAreNotNamed(t *testing.T) {
	const path = "/home/b/.config/go/telemetry/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"
	read, mapped := fileID{dev: 2049, ino: 100}, fileID{dev: 2049, ino: 101}
	p := ptraceKept(goCompile, path, []ReadEvent{{Seq: 1, Path: path, Dev: read.dev, Ino: read.ino, Write: true}}, mapped)
	p.UnhashedOpens = []UnhashedOpen{{Path: path, Reason: reasonToolStateKept, writer: writerSnapshot{id: mapped}}}
	if e := collectToolStateOpens([]ProcessInfo{p}, toolStateRules(toolStateEnv)); len(e) != 0 {
		t.Fatalf("read events of inode %d and a mapping of inode %d were named tool state: %+v", read.ino, mapped.ino, e)
	}
}

// Read events speak only for the entry unhashToolStateReads made from them:
// an open ptrace left unhashed for another reason, on the very inode the
// process mapped and opened read-write, is not shown to be one of them.
func TestToolState_PtraceOtherUnhashedOpenOfTheKeptInodeIsNotNamed(t *testing.T) {
	const path = "/home/b/.config/go/telemetry/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"
	ino := fileID{dev: 2049, ino: 100}
	p := ptraceKept(goCompile, path, []ReadEvent{{Seq: 1, Path: path, Dev: ino.dev, Ino: ino.ino, Write: true}}, ino)
	p.UnhashedOpens = []UnhashedOpen{{Path: path, Reason: "hash failed", writer: writerSnapshot{id: ino}}}
	if e := collectToolStateOpens([]ProcessInfo{p}, toolStateRules(toolStateEnv)); len(e) != 0 {
		t.Fatalf("a hash-failed open was named tool state: %+v", e)
	}
}

// Which digests are left out of the materials is read from the signed
// unhashed opens, so a decoded record answers as the one that was signed.
func TestToolState_PtraceKeptCounterStaysOutOfMaterialsAfterDecode(t *testing.T) {
	const path = "/home/b/.config/go/telemetry/local/compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"
	ino := fileID{dev: 2049, ino: 100}
	procs := []ProcessInfo{ptraceKept(goCompile, path, []ReadEvent{{Seq: 1, Path: path, Dev: ino.dev, Ino: ino.ino, Write: true}}, ino)}
	unhashToolStateReads(procs, toolStateRules(toolStateEnv))
	b, err := json.Marshal(procs)
	if err != nil {
		t.Fatal(err)
	}
	var decoded []ProcessInfo
	if err := json.Unmarshal(b, &decoded); err != nil {
		t.Fatal(err)
	}
	for name, ps := range map[string][]ProcessInfo{"signed": procs, "decoded": decoded} {
		if ps[0].OpenedFiles[path] == nil {
			t.Errorf("%s: the open-time digest is not on record", name)
		}
		if _, material := (&CommandRun{Processes: ps}).TraceInputs()[path]; material {
			t.Errorf("%s: the kept counter is a material", name)
		}
	}
}
