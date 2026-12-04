// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package options

import (
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/stretchr/testify/assert"
)

// TestWriteStandards is #24940 item 6: every successful verify ended with the
// whole ALPS ladder ("to reach ALPS-1: Enroll an agent identity ... ALPS-3:
// requires cilockd"), links that resolve nowhere in an air gap. verify now
// prints the one line run prints; the block is run's --explain and verify's
// --format json.
func TestWriteStandards(t *testing.T) {
	g := &standards.Guidance{
		SLSABuild: standards.StandardCeiling{Spec: "SLSA Build v1.0", Ceiling: "none", Basis: "no provenance"},
		ALPS:      standards.StandardCeiling{Spec: "ALPS 0.1", Ceiling: "ALPS-0", Basis: "a human session"},
		NextSteps: []standards.NextStep{
			{ID: "enroll", Standard: standards.StandardALPS, TargetLevel: "ALPS-1", Action: "Enroll an agent identity", Docs: "https://pushgate.dev/docs/agent-sandbox"},
		},
	}
	for _, tc := range []struct {
		name    string
		g       *standards.Guidance
		explain bool
		detail  string
		want    []string
		notWant []string
	}{
		{"run: one line by default", g, false, "--explain",
			[]string{"standards:  SLSA Build ceiling none, ALPS 0.1 at most ALPS-0 in this setup (observed ceilings, NOT verified levels); --explain prints the basis and 1 next steps\n"},
			[]string{"to reach", "Enroll an agent identity", "pushgate.dev"}},
		{"verify: one line naming the json verdict", g, false, "--format json",
			[]string{"(observed ceilings, NOT verified levels); --format json prints the basis and 1 next steps\n"},
			[]string{"to reach", "Enroll an agent identity", "pushgate.dev"}},
		{"block under explain", g, true, "--explain", []string{"to reach ALPS-1:", "Enroll an agent identity"}, nil},
		{"no guidance prints nothing", nil, false, "--explain", nil, []string{"standards"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var b strings.Builder
			WriteStandards(&b, tc.g, tc.explain, "", tc.detail)
			for _, w := range tc.want {
				assert.Contains(t, b.String(), w)
			}
			for _, w := range tc.notWant {
				assert.NotContains(t, b.String(), w)
			}
			if !tc.explain && tc.g != nil {
				assert.Equal(t, 1, strings.Count(b.String(), "\n"), "the default is one line")
			}
		})
	}
}
