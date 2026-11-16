// jade:ring local

package commandrun

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"testing"
)

type goldenCase struct {
	name      string
	body, out []byte
}

func h16(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:8]) }

// goldenLines is deterministic: the same seeds must give the same lines on any
// correct build. Each line pins an input and the policy-visible output for it.
func goldenLines(t testing.TB) []string {
	t.Helper()
	var lines []string
	add := func(name string, body []byte) {
		out, err := typedNormalize(body)
		o := "ERR " + fmt.Sprint(err)
		if err == nil {
			o = string(out)
		}
		lines = append(lines, fmt.Sprintf("%s %s %s", name, h16(body), h16([]byte(o))))
	}
	r := rand.New(rand.NewSource(20261113))
	for k := 0; k < 420; k++ {
		for i, b := range bodies(t, r) {
			add(fmt.Sprintf("p%d.%d", k, i), b)
			add(fmt.Sprintf("m%d.%d", k, i), mutate(r, b))
		}
	}
	for k := 0; k < 24; k++ {
		rc := syntheticTrace(10+13*k, 1+k%7, 0, []string{"", "<&>"}[k%2])
		if k%3 == 0 {
			rc.Summary = &TraceSummary{CaptureMode: "ptrace", FanotifyOnlyDigests: map[string]string{"/f": "abc"}}
		}
		inline, err := json.Marshal(rc)
		if err != nil {
			t.Fatal(err)
		}
		rc.traceSplitThreshold = 1024
		rc.traceSkeletonNext = true // the golden pins the newest skeleton shape; skeletonCompat is the default (trace_skeleton_shape_test.go)
		if err := rc.splitTraceIfLarge(); err != nil || rc.traceOut == nil {
			t.Fatalf("split: %v", err)
		}
		d := newSkeletonDecoder()
		if err := json.Unmarshal(rc.traceOut.skeleton, d); err != nil {
			t.Fatal(err)
		}
		run, err := d.HydrateTrace(rc.traceOut.body)
		if err != nil {
			t.Fatal(err)
		}
		hv, _ := json.Marshal(run)
		lines = append(lines, fmt.Sprintf("s%d %s %s %s %s", k, h16(inline), h16(rc.traceOut.skeleton), h16(rc.traceOut.body), h16(hv)))
	}
	return lines
}

// The golden file was generated from the code BEFORE the ToV02 / marshalV02Sections
// / checkCompanionBytes refactor (origin/main 636ea123cb0bd94d101390ea8ff5ba565e85b854). The refactored
// code must reproduce every policy-visible output bit for bit: ToV02 is on the
// policy path of every command-run, so a silent change there changes verdicts.
func TestToV02RefactorReproducesPreRefactorGolden(t *testing.T) {
	raw, err := os.ReadFile("testdata/toV02_golden.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Split(strings.TrimSpace(string(raw)), "\n")
	got := goldenLines(t)
	if len(got) != len(want) {
		t.Fatalf("golden has %d lines, code produced %d", len(want), len(got))
	}
	bad := 0
	for i := range want {
		if got[i] != want[i] {
			if bad++; bad <= 5 {
				t.Errorf("line %d differs from the pre-refactor output:\n got %s\nwant %s", i, got[i], want[i])
			}
		}
	}
	if bad > 0 {
		t.Fatalf("%d of %d cases differ", bad, len(want))
	}
}
