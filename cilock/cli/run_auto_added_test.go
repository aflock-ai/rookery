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

package cli

import (
	"errors"
	"fmt"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/workflow"
	gogit "github.com/go-git/go-git/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// `cilock run -- node --test` with no -a list auto-attaches test-results
// because the node-test catalog entry emits it. node --test without a JUnit
// reporter writes no report, test-results fails with "no products to
// attest", and a run whose tests passed exited 1. An attestor the operator
// never asked for must not fail the run: its failure is a warning, and the
// verifier still refuses any policy that requires the missing evidence.
func TestSoftenAutoAddedLegs_AutoAddedFailureIsAWarning(t *testing.T) {
	agg := &workflow.AttestorRunErrors{Legs: []workflow.AttestorErrorLeg{
		{Attestor: "test-results", Err: fmt.Errorf("attestor test-results failed: %w", errors.New("no products to attest"))},
	}}

	got := classifyAttestorRunError(softenAutoAddedLegs(agg, []string{"test-results"}))
	assert.NoError(t, got, "an auto-attached attestor finding nothing must not fail the run")
	require.Len(t, agg.SoftLegs(), 1)
	assert.Contains(t, agg.SoftLegs()[0].Err.Error(), "no products to attest", "the warning keeps the attestor's reason")
	assert.Contains(t, agg.SoftLegs()[0].Err.Error(), "-a test-results", "the warning says how to require it")
}

// The operator's own list is a contract: -a test-results with no report
// stays fatal. Only the auto-added names are softened, and only when
// auto-detection added them. softenAutoAddedLegs never touches the git leg:
// the one default-attestor exception (git outside a repository, #15244) lives
// in softenDefaultGitWithoutRepo, which requires that the operator passed no
// -a at all.
func TestSoftenAutoAddedLegs_OperatorAndDefaultAttestorsStayFatal(t *testing.T) {
	cases := []struct {
		name      string
		autoAdded []string
	}{
		{"operator named it with -a", nil},
		{"a different attestor was auto-added", []string{"sarif"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			agg := &workflow.AttestorRunErrors{Legs: []workflow.AttestorErrorLeg{
				{Attestor: "test-results", Err: errors.New("attestor test-results failed: no products to attest")},
				{Attestor: "git", Err: errors.New("attestor git failed: repository does not exist")},
			}}
			got := classifyAttestorRunError(softenAutoAddedLegs(agg, c.autoAdded))
			require.Error(t, got)
			assert.Len(t, agg.FatalLegs(), 2)
		})
	}
}

// A run can fail for an auto-added attestor and a requested one at once;
// the requested one still decides the exit code.
func TestSoftenAutoAddedLegs_MixedLegsKeepTheFatalOne(t *testing.T) {
	agg := &workflow.AttestorRunErrors{Legs: []workflow.AttestorErrorLeg{
		{Attestor: "sarif", Err: errors.New("attestor sarif failed: no sarif file found")},
		{Attestor: "command-run", Err: errors.New("attestor command-run failed: exit status 1")},
		{Attestor: "sbom", Err: fmt.Errorf("attestor sbom failed: %w", attestation.NewSoftError("no SBOM file found"))},
	}}
	got := classifyAttestorRunError(softenAutoAddedLegs(agg, []string{"sarif", "sbom"}))
	require.Error(t, got)
	fatal := agg.FatalLegs()
	require.Len(t, fatal, 1)
	assert.Equal(t, "command-run", fatal[0].Attestor)
	assert.Len(t, agg.SoftLegs(), 2)
}

// Errors that are not an attestor aggregate (signer, storage) pass through.
func TestSoftenAutoAddedLegs_NonAggregatePassesThrough(t *testing.T) {
	raw := errors.New("failed to load signer")
	assert.Same(t, raw, softenAutoAddedLegs(raw, []string{"test-results"}))
	assert.NoError(t, softenAutoAddedLegs(nil, []string{"test-results"}))
}

// #15244. A default git attestor in a directory that is not a repository
// (an ALPS launch workspace, an unpacked tarball) has nothing to observe.
// That is not a failed observation: the run's command succeeded and was
// signed. The leg is demoted to a warning, no git attestation is recorded, and
// a policy that requires one still refuses the run (ErrMissingAttestation).
func TestSoftenDefaultGitWithoutRepo_DefaultedGitOutsideARepoIsAWarning(t *testing.T) {
	agg := &workflow.AttestorRunErrors{Legs: []workflow.AttestorErrorLeg{
		{Attestor: "git", Err: fmt.Errorf("attestor git failed: %w", gogit.ErrRepositoryNotExists)},
	}}
	got := classifyAttestorRunError(softenDefaultGitWithoutRepo(agg, true))
	assert.NoError(t, got)
	require.Len(t, agg.SoftLegs(), 1)
	msg := agg.SoftLegs()[0].Err.Error()
	assert.Contains(t, msg, "not a git repository")
	assert.Contains(t, msg, "-a git", "the warning says how to make the absence fatal")
	assert.Contains(t, msg, "policy", "the warning says a policy requiring git evidence will refuse the run")
}

// The operator naming attestors (even naming git) keeps git fatal, and so
// does every other git failure: a repository that exists but cannot be read
// is a failed observation, not an absent one.
func TestSoftenDefaultGitWithoutRepo_StaysFatalWhenItShould(t *testing.T) {
	cases := []struct {
		name      string
		defaulted bool
		err       error
	}{
		{"operator passed -a", false, fmt.Errorf("attestor git failed: %w", gogit.ErrRepositoryNotExists)},
		{"repository present but unreadable", true, errors.New("attestor git failed: could not resolve HEAD")},
		{"worktree root mismatch", true, errors.New("attestor git failed: the working directory is inside the worktree root")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			agg := &workflow.AttestorRunErrors{Legs: []workflow.AttestorErrorLeg{{Attestor: "git", Err: c.err}}}
			require.Error(t, classifyAttestorRunError(softenDefaultGitWithoutRepo(agg, c.defaulted)))
			assert.Len(t, agg.FatalLegs(), 1)
		})
	}
}

// Only the git leg is touched: another failing default or a failing command
// still decides the exit code.
func TestSoftenDefaultGitWithoutRepo_OtherLegsStayFatal(t *testing.T) {
	agg := &workflow.AttestorRunErrors{Legs: []workflow.AttestorErrorLeg{
		{Attestor: "git", Err: fmt.Errorf("attestor git failed: %w", gogit.ErrRepositoryNotExists)},
		{Attestor: "environment", Err: errors.New("attestor environment failed: boom")},
	}}
	require.Error(t, classifyAttestorRunError(softenDefaultGitWithoutRepo(agg, true)))
	require.Len(t, agg.FatalLegs(), 1)
	assert.Equal(t, "environment", agg.FatalLegs()[0].Attestor)
	assert.Len(t, agg.SoftLegs(), 1)
}

func TestSoftenDefaultGitWithoutRepo_NonAggregatePassesThrough(t *testing.T) {
	raw := errors.New("failed to load signer")
	assert.Same(t, raw, softenDefaultGitWithoutRepo(raw, true))
	assert.NoError(t, softenDefaultGitWithoutRepo(nil, true))
}
