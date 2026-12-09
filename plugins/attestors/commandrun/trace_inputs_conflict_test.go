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

// #13339 (Adobe F27, F28): when two processes in one step read a path with
// different contents, TraceInputs kept whichever digest the process order put
// last. artifactsFrom compares that one digest with the producer's, so a swap
// between two reads (swap the source in, compile, put the original back)
// passed whenever the surviving digest was the clean one.

package commandrun

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

const (
	readA = "3079fc0000000000000000000000000000000000000000000000000000000000"
	readB = "2ffd560000000000000000000000000000000000000000000000000000000000"
	readC = "9c11000000000000000000000000000000000000000000000000000000000000"
)

func sha256Set(hex string) cryptoutil.DigestSet {
	return cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: hex}
}

func inputDigest(t *testing.T, rc *CommandRun, path string) (cryptoutil.DigestSet, string) {
	t.Helper()
	e, ok := rc.TraceInputs()[path]
	if !ok {
		t.Fatalf("%s missing from TraceInputs", path)
	}
	ds, err := cryptoutil.NewDigestSet(e.Digest)
	if err != nil {
		t.Fatal(err)
	}
	return ds, e.Source
}

// conflictPair builds a CommandRun whose two processes read path with
// contents a and b (sha256 hex).
func conflictPair(path, a, b string) *CommandRun {
	rc := New()
	rc.Processes = []ProcessInfo{
		{ProcessID: 10, OpenedFiles: map[string]cryptoutil.DigestSet{path: sha256Set(a)}},
		{ProcessID: 11, OpenedFiles: map[string]cryptoutil.DigestSet{path: sha256Set(b)}},
	}
	return rc
}

// producerDigest is the digest set a producer's product carries for a file
// with exactly these bytes: what artifactsFrom compares the material against.
func producerDigest(t *testing.T, content []byte) cryptoutil.DigestSet {
	t.Helper()
	ds, err := cryptoutil.CalculateDigestSetFromBytes(content, []cryptoutil.DigestValue{
		{Hash: crypto.SHA256},
		{Hash: crypto.SHA256, GitOID: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

func TestTraceInputsDisagreeingReadsMatchNoSingleContent(t *testing.T) {
	const path = "/w/src/main/HealthServlet.java"
	clean := sha256Set(readA)
	swapped := sha256Set(readB)
	procs := func(first, second cryptoutil.DigestSet) []ProcessInfo {
		return []ProcessInfo{
			{ProcessID: 10, OpenedFiles: map[string]cryptoutil.DigestSet{path: first}},
			{ProcessID: 11, OpenedFiles: map[string]cryptoutil.DigestSet{path: second}},
		}
	}

	rc := New()
	rc.Processes = procs(clean, swapped)
	got, source := inputDigest(t, rc, path)
	for name, single := range map[string]cryptoutil.DigestSet{"clean": clean, "swapped": swapped} {
		if got.Equal(single) {
			t.Errorf("material for %s equals the %s read alone; artifactsFrom against a producer that wrote it would pass", path, name)
		}
	}
	if source != traceInputConflictSource {
		t.Errorf("source = %q, want %q", source, traceInputConflictSource)
	}

	// Process order must not decide the material.
	rc.Processes = procs(swapped, clean)
	again, _ := inputDigest(t, rc, path)
	if !again.Equal(got) {
		t.Errorf("material depends on process order: %v vs %v", got, again)
	}
}

func TestTraceInputsAgreeingReadsKeepTheContent(t *testing.T) {
	const path = "/w/src/main/A.java"
	d := sha256Set("aa00000000000000000000000000000000000000000000000000000000000000")
	rc := New()
	rc.Processes = []ProcessInfo{
		{ProcessID: 10, OpenedFiles: map[string]cryptoutil.DigestSet{path: d}},
		{ProcessID: 11, OpenedFiles: map[string]cryptoutil.DigestSet{path: nil}}, // write-only or O_PATH open
		{ProcessID: 12, OpenedFiles: map[string]cryptoutil.DigestSet{path: d}},
	}
	got, source := inputDigest(t, rc, path)
	if !got.Equal(d) {
		t.Errorf("material = %v, want %v", got, d)
	}
	if source != "trace-readtap" {
		t.Errorf("source = %q, want trace-readtap", source)
	}
}

// The material for a conflicted path must be reproducible: the same reads give
// the same signed bytes, from any process order and any run. A per-run random
// key makes the attestation differ for identical captures (review round 3 on
// #13354) and leaves an auditor unable to recompute it from
// Processes[].OpenedFiles.
func TestTraceInputsConflictMaterialIsDeterministic(t *testing.T) {
	const path = "/w/src/main/HealthServlet.java"
	first, _ := inputDigest(t, conflictPair(path, readA, readB), path)
	for i := 0; i < 8; i++ {
		again, _ := inputDigest(t, conflictPair(path, readA, readB), path)
		if !again.Equal(first) {
			t.Fatalf("run %d: material %v differs from the first run's %v for identical reads", i, again, first)
		}
	}
	swapped, _ := inputDigest(t, conflictPair(path, readB, readA), path)
	if !swapped.Equal(first) {
		t.Errorf("process order changed the material: %v vs %v", swapped, first)
	}
	// Repeated calls on one CommandRun agree too.
	rc := conflictPair(path, readA, readB)
	one, _ := inputDigest(t, rc, path)
	two, _ := inputDigest(t, rc, path)
	if !one.Equal(two) {
		t.Errorf("two TraceInputs calls on one run disagree: %v vs %v", one, two)
	}
}

// A different path or a different set of contents is a different conflict. If
// two conflicts shared one material, the material attestor would fold their
// Merkle leaves into one (equal digests dedupe to a single leaf), and the
// policy could not tell them apart.
func TestTraceInputsConflictMaterialBindsPathAndContents(t *testing.T) {
	base, _ := inputDigest(t, conflictPair("/w/p", readA, readB), "/w/p")
	for _, tc := range []struct {
		name, path string
		rc         *CommandRun
	}{
		{"other path", "/w/q", conflictPair("/w/q", readA, readB)},
		{"other second read", "/w/p", conflictPair("/w/p", readA, readC)},
		{"other first read", "/w/p", conflictPair("/w/p", readC, readB)},
	} {
		got, _ := inputDigest(t, tc.rc, tc.path)
		if got.Equal(base) {
			t.Errorf("%s: material equals the (/w/p, a, b) conflict's", tc.name)
		}
	}
	// Three contents are not the same conflict as two of them.
	three := conflictPair("/w/p", readA, readB)
	three.Processes = append(three.Processes, ProcessInfo{ProcessID: 12, OpenedFiles: map[string]cryptoutil.DigestSet{"/w/p": sha256Set(readC)}})
	got, _ := inputDigest(t, three, "/w/p")
	if got.Equal(base) {
		t.Error("a path read with three contents has the same material as one read with two")
	}
	// Run-together reads must not collide with separate ones: the encoding
	// has to be unambiguous, not merely joined with a separator.
	joined := conflictPair("/w/p", readA, readB+"\n\nsha256:"+readC)
	split := conflictPair("/w/p", readA+"\n\nsha256:"+readB, readC)
	j, _ := inputDigest(t, joined, "/w/p")
	s, _ := inputDigest(t, split, "/w/p")
	if j.Equal(s) {
		t.Error("two different read sets whose joined text is identical share a material")
	}
}

// A producer controls the bytes of its own output, so its ordinary sha256 can be
// the sha256 of any bytes it chooses. If the conflict material were the sha256 of
// anything a producer can write down, it would write those bytes and its product
// would match the material (rounds 1 and 2 on #13354). Round 1 hashed a public
// preimage; round 2 added a random key, which fixed forgery by giving up
// determinism. The material must be neither: not the sha256 of any candidate
// preimage built from the inputs, and still reproducible.
func TestTraceInputsConflictCannotBeForgedByAProducer(t *testing.T) {
	const path = "/w/src/main/HealthServlet.java"
	got, _ := inputDigest(t, conflictPair(path, readA, readB), path)

	ka, kb := "sha256:"+readA, "sha256:"+readB
	rawA, _ := hex.DecodeString(readA)
	rawB, _ := hex.DecodeString(readB)
	tags := []string{"", "rookery/commandrun conflicting-reads v1\n", "conflict", "conflicting-reads", "trace-readtap-conflict", "rookery/commandrun conflicting-reads v2\n"}
	var candidates [][]byte
	for _, tag := range tags {
		for _, sep := range []string{"", "\n", "\n\n", "\x00", ":", ","} {
			for _, pair := range [][2]string{{ka, kb}, {kb, ka}, {readA, readB}, {readB, readA}, {path + sep + ka, path + sep + kb}} {
				candidates = append(candidates,
					[]byte(tag+pair[0]+sep+pair[1]),
					[]byte(tag+pair[0]+sep+pair[1]+sep),
					[]byte(tag+path+sep+pair[0]+sep+pair[1]),
					[]byte(tag+path+sep+pair[0]+sep+pair[1]+sep),
				)
			}
			candidates = append(candidates, append(append([]byte(tag), rawA...), rawB...), append(append([]byte(tag), rawB...), rawA...))
		}
		candidates = append(candidates, []byte(tag+path))
	}
	// The exact bytes round 1 hashed.
	candidates = append(candidates,
		[]byte("rookery/commandrun conflicting-reads v1\n"+kb+"\n\n"+ka+"\n\n"),
		[]byte("rookery/commandrun conflicting-reads v1\n"+ka+"\n\n"+kb+"\n\n"))

	for i, content := range candidates {
		if got.Equal(producerDigest(t, content)) {
			t.Fatalf("candidate %d (%q): a producer that wrote these bytes matches the conflict material", i, content)
		}
	}
	// Nor is it one of the degenerate values a verifier might treat as "none".
	if got.Equal(sha256Set(strings.Repeat("0", 64))) {
		t.Error("conflict material is the all-zero digest")
	}
}

// The list above guesses at preimages. This one does not: whatever bytes the
// implementation commits to, a producer that writes those bytes must not get the
// material back from SHA-256. This is the property the round 1 and round 2 fixes
// each had to give up something to get.
func TestConflictingReadsDigestIsNotTheSHA256OfItsOwnPreimage(t *testing.T) {
	const path = "/w/src/main/HealthServlet.java"
	reads := []map[string]string{{"sha256": readA}, {"sha256": readB}}
	preimage := conflictingReadsPreimage(path, reads)
	material := conflictingReadsDigest(path, reads)["sha256"]

	if got := hex.EncodeToString(sha256Sum(preimage)); got == material {
		t.Fatalf("material is the SHA-256 of its own preimage (%q): a producer that wrote the preimage would match", preimage)
	}
	// The same must hold for the preimage a producer would write with the reads
	// in the other order, and with the domain tag left off.
	for _, alt := range [][]byte{
		conflictingReadsPreimage(path, []map[string]string{{"sha256": readB}, {"sha256": readA}}),
		preimage[len(conflictingReadsDomain):],
	} {
		if hex.EncodeToString(sha256Sum(alt)) == material {
			t.Fatalf("material is the SHA-256 of %q", alt)
		}
	}
	// And it is a 32-byte value the material Merkle leaf accepts.
	if raw, err := hex.DecodeString(material); err != nil || len(raw) != 32 {
		t.Fatalf("material %q is not a 32-byte hex digest (err=%v)", material, err)
	}
}

func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

// procsReading is one process per digest, each reading path with it.
func procsReading(path string, digests ...string) []ProcessInfo {
	ps := make([]ProcessInfo, 0, len(digests))
	for i, d := range digests {
		ps = append(ps, ProcessInfo{ProcessID: 10 + i, OpenedFiles: map[string]cryptoutil.DigestSet{path: sha256Set(d)}})
	}
	return ps
}

// The explained sources (#24999, design section 11). Each case is one path
// read with two contents by two processes; what differs is what the trace
// holds about the opens that read it. `want` is the conflict's signed source.
func TestConflictSourceIsExplainedOnlyByEveryRead(t *testing.T) {
	const path = "/w/HealthServlet.java"
	const dev, ino = 7, 100
	read := func(seq uint64, opts ...func(*ReadEvent)) ReadEvent {
		ev := ReadEvent{Seq: seq, Path: path, Dev: dev, Ino: ino}
		for _, o := range opts {
			o(&ev)
		}
		return ev
	}
	writable := func(ev *ReadEvent) { ev.Write = true }
	otherFile := func(ev *ReadEvent) { ev.Ino = ino + 1 }
	noIdentity := func(ev *ReadEvent) { ev.Dev, ev.Ino = 0, 0 }
	writes := func(ws ...FileWrite) ProcessInfo { return ProcessInfo{FileOps: &FileActivity{Writes: ws}} }
	replace := func(seq uint64) FileWrite { return FileWrite{Path: path, Seq: seq, Replaces: true, Dev: dev, Ino: ino} }
	const (
		unexplained = "trace-readtap"
		ownWrite    = "trace-own-write"
		writeOpen   = "trace-write-open"
	)
	unproven := writes(replace(5))
	unproven.DescentUnproven = true
	for _, tc := range []struct {
		name string
		// writer is a third process, which reads nothing.
		writer  ProcessInfo
		a, b    []ReadEvent
		ledgerA bool // process a has no read events; the eBPF ledger credits its reads
		want    string
	}{
		{name: "no write at all", a: []ReadEvent{read(1)}, b: []ReadEvent{read(2)}, want: unexplained},
		{name: "F27: rewritten between the two reads", writer: writes(replace(5)),
			a: []ReadEvent{read(1)}, b: []ReadEvent{read(9)}, want: unexplained},
		{name: "F27 with a later read by the first reader", writer: writes(replace(5)),
			a: []ReadEvent{read(6), read(1)}, b: []ReadEvent{read(9)}, want: unexplained},
		{name: "both reads follow the write that emptied the file", writer: writes(replace(5)),
			a: []ReadEvent{read(6)}, b: []ReadEvent{read(9)}, want: ownWrite},
		{name: "the earliest replacing open counts", writer: writes(replace(8), replace(5)),
			a: []ReadEvent{read(6)}, b: []ReadEvent{read(9)}, want: ownWrite},
		{name: "a read numbered as the replacing open is not after it", writer: writes(replace(6)),
			a: []ReadEvent{read(6)}, b: []ReadEvent{read(9)}, want: unexplained},
		{name: "an appending open leaves the given bytes", writer: writes(FileWrite{Path: path, Seq: 5, Dev: dev, Ino: ino}),
			a: []ReadEvent{read(6)}, b: []ReadEvent{read(9)}, want: unexplained},
		{name: "a file renamed over the name is not the file emptied", writer: writes(replace(5)),
			a: []ReadEvent{read(6)}, b: []ReadEvent{read(9, otherFile)}, want: unexplained},
		{name: "a read with no identity cannot be placed", writer: writes(replace(5)),
			a: []ReadEvent{read(6)}, b: []ReadEvent{read(9, noIdentity)}, want: unexplained},
		{name: "a write record with no identity places nothing", writer: writes(FileWrite{Path: path, Seq: 5, Replaces: true}),
			a: []ReadEvent{read(6, noIdentity)}, b: []ReadEvent{read(9, noIdentity)}, want: unexplained},
		{name: "a replacing open by an unproven process is no evidence", writer: unproven,
			a: []ReadEvent{read(6)}, b: []ReadEvent{read(9)}, want: unexplained},
		{name: "a replacing open of another path", writer: writes(FileWrite{Path: path + ".bak", Seq: 5, Replaces: true, Dev: dev, Ino: ino}),
			a: []ReadEvent{read(6)}, b: []ReadEvent{read(9)}, want: unexplained},
		{name: "every read through an open that asked for write access",
			a: []ReadEvent{read(1, writable)}, b: []ReadEvent{read(2, writable)}, want: writeOpen},
		{name: "a keeper reads its own state back read-only",
			a: []ReadEvent{read(1, writable), read(3)}, b: []ReadEvent{read(2, writable)}, want: writeOpen},
		{name: "a read-only read before the process's own writable open",
			a: []ReadEvent{read(3, writable), read(1)}, b: []ReadEvent{read(2, writable)}, want: unexplained},
		{name: "a read-only read by a process that never opened it writable",
			a: []ReadEvent{read(1, writable)}, b: []ReadEvent{read(2)}, want: unexplained},
		{name: "another process's writable open explains nothing for a reader",
			a: []ReadEvent{read(1, writable), read(4, writable)}, b: []ReadEvent{read(5)}, want: unexplained},
		{name: "a writable open of another file at the path",
			a: []ReadEvent{read(1, writable, otherFile), read(3)}, b: []ReadEvent{read(2, writable)}, want: unexplained},
		{name: "own-write and writable reads together take the weaker source", writer: writes(replace(5)),
			a: []ReadEvent{read(1, writable)}, b: []ReadEvent{read(9)}, want: writeOpen},
		{name: "a digest with no read event and no ledger credit", writer: writes(replace(5)),
			b: []ReadEvent{read(9)}, want: unexplained},
		{name: "a digest the ledger credits to the build", writer: writes(replace(5)),
			ledgerA: true, b: []ReadEvent{read(9)}, want: ownWrite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ps := procsReading(path, readA, readB)
			ps[0].ReadEvents, ps[1].ReadEvents = tc.a, tc.b
			if tc.ledgerA {
				ps[0].BuildWrittenReads = []string{path}
			}
			// The verdict must not depend on where the writer sits.
			for _, order := range [][]ProcessInfo{{tc.writer, ps[0], ps[1]}, {ps[1], ps[0], tc.writer}} {
				rc := New()
				rc.Processes = order
				entries := rc.TraceInputConflicts()[path]
				if len(entries) != 2 {
					t.Fatalf("conflict entries = %+v, want both contents", entries)
				}
				for _, e := range entries {
					if e.Source != tc.want {
						t.Errorf("source = %q, want %q", e.Source, tc.want)
					}
				}
				// Until the material attestor reads TraceInputConflicts, the
				// material of every disputed path, explained or not, stays the
				// value no producer can match (#13354), so nothing the step
				// signs changes in this slice.
				if e := rc.TraceInputs()[path]; e.Source != traceInputConflictSource {
					t.Errorf("material = %+v, want the %s commitment for a disputed path", e, traceInputConflictSource)
				}
			}
		})
	}
}

// A path read with one content is a material with the ordinary source, even
// when every read of it followed the step's own write: only a conflict is
// ever explained.
func TestOwnWrittenSingleContentStaysAnOrdinaryMaterial(t *testing.T) {
	const path = "/w/gen.go"
	rc := New()
	rc.Processes = procsReading(path, readA, readA)
	rc.Processes[0].ReadEvents = []ReadEvent{{Seq: 6, Path: path, Dev: 7, Ino: 100}}
	rc.Processes[1].ReadEvents = []ReadEvent{{Seq: 9, Path: path, Dev: 7, Ino: 100}}
	rc.Processes[0].FileOps = &FileActivity{Writes: []FileWrite{{Path: path, Seq: 5, Replaces: true, Dev: 7, Ino: 100}}}
	e, ok := rc.TraceInputs()[path]
	if !ok || e.Source != "trace-readtap" || e.Digest["sha256"] != readA {
		t.Errorf("material = %+v (present %v), want %s from trace-readtap", e, ok, readA)
	}
	if c := rc.TraceInputConflicts(); len(c) != 0 {
		t.Errorf("conflicts = %v, want none", c)
	}
}
