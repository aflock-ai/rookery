// code-review_validate_test.go runs the attestor against a REAL result file
// written by `jade review worker-run` on a mint worker (testifysec/judge),
// the proof-of-life harness against actual runner output rather than the
// synthetic result in code-review_test.go.
//
// Usage:
//
//	# 1. Run a review on a worker (or locally with a pooled Codex credential):
//	jade review worker-run lane-a <head> <base> <mainSha> < auth.json | tee run.log
//	sed -n 's/^review-result-json //p' run.log > review.json
//	# 2. Point the harness at it:
//	CODE_REVIEW_VALIDATE_RESULT=review.json \
//	    go test -tags validate -run TestValidateAgainstRealResult \
//	    github.com/aflock-ai/rookery/plugins/attestors/code-review
//
// The build tag keeps this out of normal CI.

//go:build validate

package code_review

import (
	"os"
	"testing"
)

func TestValidateAgainstRealResult(t *testing.T) {
	path := os.Getenv("CODE_REVIEW_VALIDATE_RESULT")
	if path == "" {
		t.Skip("set CODE_REVIEW_VALIDATE_RESULT to a review-result-json file from jade review worker-run")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	a := New()
	if err := a.Load(raw); err != nil {
		t.Fatalf("a real runner result was refused: %v", err)
	}
	subjects := a.Subjects()
	if _, ok := subjects[HeadSubject(a.Head)]; !ok || len(subjects) != 1 {
		t.Errorf("subjects %v, want only %s", subjects, HeadSubject(a.Head))
	}
	t.Logf("head=%s base=%s verdict=%s scope=%s model=%s session=%s phases=%v", a.Head, a.Base, a.Verdict, a.Scope, a.Config.Model, a.Reviewer.Session, a.Phases)
}
