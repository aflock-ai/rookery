// jade:ring local

package policy

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
)

// Adobe's three build-step policies (build.rego, build_trace.rego,
// build_commands.rego, as the job signs them) in ONE evaluation, through
// topdown and through the compiled backend with the Router's shared checks.
// Every deny rule is made to fire on the policy-visible shape of a command-run
// trace (fileOps are objects there), including the src_read self-join that the
// compiled backend runs as a hash join.
func TestAdobeBuildStepThroughBackends(t *testing.T) {
	pols := make([]RegoPolicy, 0, 3)
	for _, n := range []string{"build.rego", "build_trace.rego", "build_commands.rego"} {
		b, err := os.ReadFile("testdata/adobe_build/" + n)
		if err != nil {
			t.Fatal(err)
		}
		pols = append(pols, RegoPolicy{Name: n, Module: b})
	}
	set := NewPolicySet(pols)
	td, cb := sharedBackend{NewTopdownBackend()}, sharedBackend{NewCompiledBackend(4)}
	if !cb.Supports(set) {
		t.Fatalf("the Adobe build step is not supported by the compiled backend: %s", cb.EvalBackend.(*compiledBackend).programs(context.Background(), set).whyNot)
	}
	base := func(extraProcs, exit, capture, cmd string) string {
		return fmt.Sprintf(`{"exitcode":%s,"summary":{"captureMode":%q},"cmd":%s,"comms":["mvn","java"],
 "paths":["/usr/bin/mvn","/usr/bin/java","/w/src/A.java","/w/src/B.java","/usr/bin/curl","/w/target/x.class"],
 "cmdlines":["mvn -B clean install"],
 "digests":[{"digests":{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}},{"digests":{"sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}],
 "processes":[{"processid":1,"commId":0,"execPathId":0,"cmdlineId":0},{"processid":2,"commId":1,"execPathId":1,"cmdlineId":0}%s]}`, exit, capture, cmd, extraProcs)
	}
	mvn := `["mvn","-B","clean","install"]`
	cases := map[string]string{
		"benign":           base("", "0", "trace", mvn),
		"build failed":     base("", "2", "trace", mvn),
		"not traced":       base("", "0", "none", mvn),
		"not mvn":          base("", "0", "trace", `["sh"]`),
		"unapproved prog":  base(`,{"processid":9,"commId":0,"execPathId":4,"cmdlineId":-1}`, "0", "trace", mvn),
		"write under src":  base(`,{"processid":9,"commId":0,"execPathId":1,"cmdlineId":0,"fileOps":{"writes":[{"path":"/w/src/A.java","bytes":1}]}}`, "0", "trace", mvn),
		"rename into src":  base(`,{"processid":9,"commId":0,"execPathId":1,"cmdlineId":0,"fileOps":{"renames":[{"oldPath":"/tmp/x","newPath":"/w/src/A.java"}]}}`, "0", "trace", mvn),
		"delete in src":    base(`,{"processid":9,"commId":0,"execPathId":1,"cmdlineId":0,"fileOps":{"deletes":[{"path":"/w/src/A.java"}]}}`, "0", "trace", mvn),
		"two digests":      base(`,{"processid":8,"commId":0,"execPathId":1,"cmdlineId":0,"openedFiles":[{"pathId":2,"digestId":0}]},{"processid":9,"commId":0,"execPathId":1,"cmdlineId":0,"openedFiles":[{"pathId":2,"digestId":1}]}`, "0", "trace", mvn),
		"one digest twice": base(`,{"processid":8,"commId":0,"execPathId":1,"cmdlineId":0,"openedFiles":[{"pathId":2,"digestId":0}]},{"processid":9,"commId":0,"execPathId":1,"cmdlineId":0,"openedFiles":[{"pathId":2,"digestId":0}]}`, "0", "trace", mvn),
	}
	denied := 0
	for name, in := range cases {
		req := EvalRequest{Set: set, AttestorType: "command-run", PredicateType: "https://aflock.ai/attestations/command-run/v0.3", Input: NewMapInput(regoGenDecode(t, in), nil)}
		tres, terr := td.Eval(context.Background(), req)
		cres, cerr := cb.Eval(context.Background(), req)
		if cerr != nil && strings.Contains(cerr.Error(), ErrUnsupportedAtRuntime.Error()) {
			t.Errorf("%s: fell back to topdown: %v", name, cerr)
			continue
		}
		if mm := compareResults(tres, terr, cres, cerr); mm != "" {
			t.Errorf("%s: %s", name, mm)
		}
		if tres.Denied {
			denied++
		}
	}
	if denied < 8 {
		t.Errorf("only %d of %d cases denied: the fixtures no longer make each rule fire", denied, len(cases))
	}
}
