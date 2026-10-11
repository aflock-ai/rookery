// jade:ring local

package attestation

import (
	"errors"
	"fmt"
	"math/rand"
	"testing"
	"time"

	"github.com/invopop/jsonschema"
)

// orderAttestor finishes after delay, so a stage's completion order is set by
// the test rather than by the scheduler.
type orderAttestor struct {
	name    string
	runType RunType
	delay   time.Duration
	fail    bool
}

func (a *orderAttestor) Name() string               { return a.name }
func (a *orderAttestor) Type() string               { return "https://test/order/" + a.name }
func (a *orderAttestor) RunType() RunType           { return a.runType }
func (a *orderAttestor) Schema() *jsonschema.Schema { return nil }
func (a *orderAttestor) Attest(*AttestationContext) error {
	time.Sleep(a.delay)
	if a.fail {
		return errors.New("deliberate failure")
	}
	return nil
}

// A stage runs its attestors concurrently, and the collection used to list
// them in completion order: git and environment, both prematerial, swapped
// between runs of the same command (merge-queue runs 38079444571 and
// 38085257185, 2026-10-10). Completed attestors must come out in run-type
// order and, within a stage, in the order they were given, however the
// stage's attestors happen to finish. Failed attestors keep their place.
func TestRunAttestorsRecordsAStageInInputOrder(t *testing.T) {
	rng := rand.New(rand.NewSource(1)) //nolint:gosec // test scheduling jitter, not security
	for run := 0; run < 60; run++ {
		var given []Attestor
		var want []string
		for _, stage := range []struct {
			rt RunType
			n  int
		}{{PreMaterialRunType, 5}, {ExecuteRunType, 1}, {PostProductRunType, 3}} {
			for i := 0; i < stage.n; i++ {
				// The first run reverses each stage's finish order outright;
				// the rest jitter it.
				delay := time.Duration(stage.n-i) * 3 * time.Millisecond
				if run > 0 {
					delay = time.Duration(rng.Intn(4000)) * time.Microsecond
				}
				a := &orderAttestor{
					name:    fmt.Sprintf("%s-%d", stage.rt, i),
					runType: stage.rt,
					delay:   delay,
					fail:    i == 1,
				}
				given = append(given, a)
				want = append(want, a.name)
			}
		}
		ctx, err := NewContext("order", given)
		if err != nil {
			t.Fatal(err)
		}
		if err := ctx.RunAttestors(); err != nil {
			t.Fatal(err)
		}
		completed := ctx.CompletedAttestors()
		got := make([]string, 0, len(completed))
		for _, c := range completed {
			got = append(got, c.Attestor.Name())
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("run %d recorded\n  %v\nwant the input order\n  %v", run, got, want)
		}
	}
}
