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

package policyverify

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/stretchr/testify/require"
)

// A rejected external that the policy does not require fails the verify
// through a step that reads it. The generic "policy verification failed" said
// nothing about why, so the rejection is named: which external, and the rule's
// own message (the verdict, for example).
func TestExternalRejectionLinesNameTheExternalAndTheRule(t *testing.T) {
	results := map[string]policy.ExternalResult{
		"zeta": {Name: "zeta"},
		"code-review": {
			Name: "code-review",
			Rejected: []policy.RejectedExternal{
				{Reason: errors.New(`rego policy "review" denied: review verdict CHANGES_REQUESTED`)},
			},
		},
		"change-approval": {
			Name:    "change-approval",
			Unbound: []policy.RejectedExternal{{Reason: errors.New("is bound to commit aaa, not bbb")}},
		},
	}
	require.Equal(t, []string{
		`external attestation "change-approval" was found but is not bound to the commit: is bound to commit aaa, not bbb`,
		`external attestation "code-review" was rejected: rego policy "review" denied: review verdict CHANGES_REQUESTED`,
	}, externalRejectionLines(results))
	require.Empty(t, externalRejectionLines(nil))
}

// levelRecorder records the message logged at each level.
type levelRecorder struct {
	mu            sync.Mutex
	errors, warns []string
}

func (r *levelRecorder) add(to *[]string, msg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	*to = append(*to, msg)
}
func (r *levelRecorder) Errorf(f string, a ...interface{}) { r.add(&r.errors, fmt.Sprintf(f, a...)) }
func (r *levelRecorder) Error(a ...interface{})            { r.add(&r.errors, fmt.Sprint(a...)) }
func (r *levelRecorder) Warnf(f string, a ...interface{})  { r.add(&r.warns, fmt.Sprintf(f, a...)) }
func (r *levelRecorder) Warn(a ...interface{})             { r.add(&r.warns, fmt.Sprint(a...)) }
func (r *levelRecorder) Debugf(string, ...interface{})     {}
func (r *levelRecorder) Debug(...interface{})              {}
func (r *levelRecorder) Infof(string, ...interface{})      {}
func (r *levelRecorder) Info(...interface{})               {}

// A rejected external is a verdict about the evidence, not the verifier
// failing: the platform logs a failed policy as a warning and keeps the error
// level for an engine that could not answer (judge-api
// pkg/workflow/activities/cilock/verdict_log_level_test.go). Logged as an
// error, it was all 31 error lines judge-api wrote in an hour of prod
// (2026-11-26 11:09-12:09Z), every one a push-trivy or push-semgrep report the
// fleet-jade-build rule denied.
func TestLogExternalRejectionsIsAWarningNotAnError(t *testing.T) {
	prev := log.GetLogger()
	rec := &levelRecorder{}
	log.SetLogger(rec)
	t.Cleanup(func() { log.SetLogger(prev) })

	results := map[string]policy.ExternalResult{
		"fleet-jade-build": {
			Name:     "fleet-jade-build",
			Rejected: []policy.RejectedExternal{{Reason: errors.New("this push-trivy report's main is not one Pushgate holds")}},
		},
	}
	logExternalRejections(nil, false, results)
	require.Empty(t, rec.errors, "a rejected external is a verdict, not an error")
	require.Equal(t, []string{
		`external attestation "fleet-jade-build" was rejected: this push-trivy report's main is not one Pushgate holds`,
	}, rec.warns)

	// Accepted, or failed with an error that already names the cause: nothing.
	rec.warns = nil
	logExternalRejections(nil, true, results)
	logExternalRejections(errors.New("policy not met"), false, results)
	require.Empty(t, rec.warns)
	require.Empty(t, rec.errors)
}
