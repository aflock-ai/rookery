// jade:ring local

package commandrun

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math/rand"
	"sort"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// typedNormalize is the reference: what a policy sees today for a companion body.
func typedNormalize(body []byte) ([]byte, error) {
	p, err := decodeTraceBody(body)
	if err != nil {
		return nil, err
	}
	return json.Marshal(FromV02(p))
}

func digestSet(i int) cryptoutil.DigestSet {
	return cryptoutil.DigestSet{{Hash: crypto.SHA256}: fmt.Sprintf("%064x", i)}
}

func genRun(r *rand.Rand, procs int, withWrites bool) *CommandRun {
	rc := New()
	rc.Cmd = []string{"sh", "-c", "echo <hi> & \u2028 x"}
	rc.Stdout = "out <&> \xff \u2028"
	for i := 0; i < procs; i++ {
		pi := ProcessInfo{
			Program: fmt.Sprintf("/usr/bin/p%d", r.Intn(7)), ProcessID: i + 1, ParentPID: i,
			Comm: fmt.Sprintf("c%d", r.Intn(3)), Cmdline: fmt.Sprintf("p%d --x <y>", r.Intn(5)),
			ProgramDigest: digestSet(r.Intn(4)), ExeDigest: digestSet(r.Intn(4)),
			OpenedFiles: map[string]cryptoutil.DigestSet{},
		}
		for n := r.Intn(6); n > 0; n-- {
			pi.OpenedFiles[fmt.Sprintf("/lib/f%d", r.Intn(12))] = digestSet(r.Intn(6))
		}
		if r.Intn(3) == 0 {
			pi.ReadEvents = []ReadEvent{{Seq: 1, Path: "/etc/r" + fmt.Sprint(r.Intn(4)), Dev: 1, Ino: 2}}
			pi.DirCreates = []DirCreate{{Seq: 2, Path: "/tmp/d" + fmt.Sprint(r.Intn(4))}}
			pi.UnhashedOpens = []UnhashedOpen{{Path: "/proc/x" + fmt.Sprint(r.Intn(3)), Reason: "proc"}}
			pi.FsVerityDigests = map[string]string{"/v/" + fmt.Sprint(r.Intn(3)): "abc"}
		}
		if withWrites && r.Intn(2) == 0 {
			pi.FileOps = &FileActivity{
				Writes:  []FileWrite{{Path: "/out/o" + fmt.Sprint(r.Intn(5)), Bytes: 10 + r.Intn(5)}, {Path: "/out/o1", Bytes: 3}},
				Renames: []FileRename{{OldPath: "/a", NewPath: "/b"}},
			}
		}
		rc.Processes = append(rc.Processes, pi)
	}
	return rc
}

func bodies(t testing.TB, r *rand.Rand) [][]byte {
	t.Helper()
	out := make([][]byte, 0, 8)
	for _, n := range []int{0, 1, 2, 30} {
		rc := genRun(r, n, false)
		b, err := json.Marshal(rc)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
		rc = genRun(r, n, true)
		co, _, err := marshalTraceV02(rc.ToV02())
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, co)
	}
	return out
}

// mutate rewrites a body into a foreign one (key order, case, table damage).
func mutate(r *rand.Rand, body []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var m map[string]any
	if dec.Decode(&m) != nil {
		return body
	}
	rev := func(k string) {
		if a, ok := m[k].([]any); ok {
			for i, j := 0, len(a)-1; i < j; i, j = i+1, j-1 {
				a[i], a[j] = a[j], a[i]
			}
		}
	}
	switch r.Intn(9) {
	case 0:
		rev("paths")
	case 1:
		if a, ok := m["paths"].([]any); ok && len(a) > 0 {
			m["paths"] = append(a, a[0], a[0])
		}
	case 2:
		if ps, ok := m["processes"].([]any); ok && len(ps) > 0 {
			ps[r.Intn(len(ps))].(map[string]any)["execPathId"] = json.Number("99999")
		}
	case 3:
		if ps, ok := m["processes"].([]any); ok {
			for _, p := range ps {
				if of, ok := p.(map[string]any)["openedFiles"].([]any); ok {
					for i, j := 0, len(of)-1; i < j; i, j = i+1, j-1 {
						of[i], of[j] = of[j], of[i]
					}
				}
			}
		}
	case 4:
		delete(m, "cmdlines")
	case 5:
		m["Paths"] = m["paths"]
		delete(m, "paths")
	case 6:
		m["extra"] = []any{1, "x"}
	case 7:
		rev("processes")
	case 8: // write spans, as a run that saw every write channel records them
		if meta, ok := m["_meta"].(map[string]any); ok {
			cols := make([]any, 0, len(v02WriteSpanColumns))
			for _, c := range v02WriteSpanColumns {
				cols = append(cols, c)
			}
			meta["writeSpanColumns"] = cols
		}
		if ps, ok := m["processes"].([]any); ok {
			for i, p := range ps {
				if i%2 == 0 {
					p.(map[string]any)["writeSpans"] = []any{
						[]any{json.Number("1"), json.Number(fmt.Sprint(10 + i)), json.Number("0"), json.Number("5"), json.Number("9"), json.Number("1")},
						[]any{json.Number("1"), json.Number("3"), json.Number("2"), json.Number("1"), json.Number("2"), json.Number("0")},
					}
				}
			}
		}
	}
	b, _ := json.Marshal(m)
	if r.Intn(4) == 0 { // processes before the tables
		var raw map[string]json.RawMessage
		_ = json.Unmarshal(b, &raw)
		pr := raw["processes"]
		delete(raw, "processes")
		var sb strings.Builder
		sb.WriteString(`{"processes":` + string(pr))
		keys := make([]string, 0, len(raw))
		for k := range raw {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			kb, _ := json.Marshal(k)
			sb.WriteString("," + string(kb) + ":" + string(raw[k]))
		}
		sb.WriteString("}")
		return []byte(sb.String())
	}
	return b
}

func checkStream(t testing.TB, body []byte) (streamed bool) {
	t.Helper()
	got, ok := StreamNormalize(body)
	if !ok {
		return false
	}
	want, err := typedNormalize(body)
	if err != nil {
		t.Fatalf("stream accepted a body the typed path refuses (%v): %.200s", err, body)
	}
	if !bytes.Equal(got, want) {
		i := 0
		for i < len(got) && i < len(want) && got[i] == want[i] {
			i++
		}
		t.Fatalf("stream differs from the typed marshal at byte %d:\n got %.160s\nwant %.160s", i, got[max(0, i-60):], want[max(0, i-60):])
	}
	return true
}

func TestStreamNormalizeProducerBodiesAreStreamed(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	for k := 0; k < 20; k++ {
		for _, b := range bodies(t, r) {
			if !checkStream(t, b) {
				t.Fatalf("producer body was not streamed: %.200s", b)
			}
		}
	}
}

func TestStreamNormalizeMutatedBodiesNeverDiffer(t *testing.T) {
	r := rand.New(rand.NewSource(8))
	streamed, total := 0, 0
	for k := 0; k < 400; k++ {
		for _, b := range bodies(t, r) {
			mb := mutate(r, b)
			total++
			if checkStream(t, mb) {
				streamed++
			}
		}
	}
	t.Logf("%d of %d mutated bodies streamed; the rest took the typed fallback", streamed, total)
}

func FuzzStreamNormalize(f *testing.F) {
	r := rand.New(rand.NewSource(9))
	for _, b := range bodies(f, r) {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, body []byte) { checkStream(t, body) })
}

// typedView is the reference for HydrateTraceView: HydrateTrace, then marshal.
func typedView(d *SkeletonDecoder, body []byte) ([]byte, error) {
	run, err := d.HydrateTrace(body)
	if err != nil {
		return nil, err
	}
	return json.Marshal(run)
}

func sameOutcome(t testing.TB, d *SkeletonDecoder, body []byte, what string) (streamed bool) {
	t.Helper()
	want, wantErr := typedView(d, body)
	got, gotErr := d.HydrateTraceView(body)
	if (wantErr == nil) != (gotErr == nil) || (wantErr != nil && wantErr.Error() != gotErr.Error()) {
		t.Fatalf("%s: outcome differs: typed err=%v, view err=%v", what, wantErr, gotErr)
	}
	if wantErr == nil && !bytes.Equal(want, got) {
		t.Fatalf("%s: view bytes differ from the typed marshal", what)
	}
	if v, ok := d.streamView(body); ok {
		if wantErr != nil {
			t.Fatalf("%s: stream vouched for a companion the typed path refuses: %v", what, wantErr)
		}
		return bytes.Equal(v, want)
	}
	return false
}

// forge re-points a skeleton's signed pointer at body, so the deeper checks run.
func forge(t testing.TB, skeleton, body []byte) *SkeletonDecoder {
	var m map[string]any
	if err := json.Unmarshal(skeleton, &m); err != nil {
		t.Fatal(err)
	}
	tr := m["_meta"].(map[string]any)["trace"].(map[string]any)
	sum := sha256.Sum256(body)
	tr["sha256"] = hex.EncodeToString(sum[:])
	tr["bytes"] = float64(len(body))
	b, _ := json.Marshal(m)
	d := newSkeletonDecoder()
	if json.Unmarshal(b, d) != nil {
		return nil
	}
	return d
}

func TestHydrateTraceViewMatchesTypedOutcome(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewSource(11))
	honest, streamedN, total := 0, 0, 0
	for k := 0; k < 30; k++ {
		rc := syntheticTrace(20+r.Intn(200), 1+r.Intn(30), 0, []string{"", "<&>"}[k%2])
		if k%3 == 0 {
			rc.Summary = &TraceSummary{CaptureMode: "ptrace", FanotifyOnlyDigests: map[string]string{"/f": "abc"}}
		}
		if k%4 == 0 {
			rc.Program = &ProgramRef{Lookup: ProgramLookupAbsolute, Path: "/usr/bin/make", RealPath: "/usr/bin/make"}
		}
		rc.traceSplitThreshold = 1024
		if err := rc.splitTraceIfLarge(); err != nil || rc.traceOut == nil {
			t.Fatalf("split: %v", err)
		}
		skeleton, companion := rc.traceOut.skeleton, rc.traceOut.body
		d := newSkeletonDecoder()
		if err := json.Unmarshal(skeleton, d); err != nil {
			t.Fatal(err)
		}
		total++
		if !sameOutcome(t, d, companion, "honest pair") {
			t.Fatalf("honest pair %d was not streamed", k)
		}
		honest++
		// a skeleton that disagrees, companion honest
		var top map[string]any
		_ = json.Unmarshal(skeleton, &top)
		for key := range top {
			if key == "_meta" {
				continue
			}
			c := maps.Clone(top)
			c[key] = perturb(c[key])
			fb, _ := json.Marshal(c)
			fd := newSkeletonDecoder()
			if json.Unmarshal(fb, fd) == nil {
				total++
				sameOutcome(t, fd, companion, "forged skeleton claim "+key)
			}
		}
		// the same, one _meta claim at a time (the pointer itself is checked at decode)
		for mk := range top["_meta"].(map[string]any) {
			if mk == "version" || mk == "sections" {
				continue
			}
			var c map[string]any
			_ = json.Unmarshal(skeleton, &c)
			meta := c["_meta"].(map[string]any)
			meta[mk] = perturb(meta[mk])
			fb, _ := json.Marshal(c)
			fd := newSkeletonDecoder()
			if json.Unmarshal(fb, fd) == nil {
				total++
				sameOutcome(t, fd, companion, "forged skeleton _meta."+mk)
			}
		}
		// a hostile companion the skeleton has been re-pointed at
		for j := 0; j < 12; j++ {
			mb := mutate(r, companion)
			if fd := forge(t, skeleton, mb); fd != nil {
				total++
				if sameOutcome(t, fd, mb, "mutated companion") {
					streamedN++
				}
			}
		}
		// the same bytes with a flipped byte, pointer re-forged
		fl := bytes.Clone(companion)
		fl[r.Intn(len(fl))] ^= 0x20
		if fd := forge(t, skeleton, fl); fd != nil {
			total++
			sameOutcome(t, fd, fl, "flipped byte")
		}
	}
	t.Logf("%d honest pairs streamed; %d of %d cases total (%d hostile cases still vouched for by the stream); every outcome matched the typed path", honest, streamedN+honest, total, streamedN)
}
