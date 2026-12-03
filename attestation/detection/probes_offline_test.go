// jade:ring local

// Copyright 2025 The Aflock Authors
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

package detection

import (
	"fmt"
	"testing"
)

func cloudDetector(name, predicate string, want bool) []byte {
	return []byte(fmt.Sprintf("apiVersion: cilock.detection/v0.1\nname: %s\ndescription: test\ncategory: [ci-context]\npre:\n  match:\n    %s: %v\n", name, predicate, want))
}

// A plan with NoNetworkProbes asks no metadata server (#24880): no cloud
// predicate fires, whichever answer it wants, and the probe ledger, the only
// route to those endpoints, stays empty.
func TestNoNetworkProbesPlanContactsNoMetadataServer(t *testing.T) {
	ResetProbeCache()
	t.Cleanup(ResetProbeCache)
	reg := NewRegistry()
	probes := []string{tagIMDSReachable, tagGCPMetadataReachable, tagAzureMetadataReachable}
	for _, p := range probes {
		reg.Register(p+"-on", cloudDetector(p+"-on", p, true))
		reg.Register(p+"-off", cloudDetector(p+"-off", p, false))
	}

	plan := RunPrePlanWith(reg, PrePlan{Argv: []string{"make"}, NoNetworkProbes: true})

	if ran := ProbesRun(); len(ran) != 0 {
		t.Fatalf("a no-network plan ran probes: %v", ran)
	}
	for _, f := range plan.Fire {
		t.Errorf("detector %s fired on a question nobody asked", f.Attestor)
	}
	for name := range plan.Inputs.NamedProbes {
		t.Errorf("the plan records an answer for %s, which was never asked", name)
	}
}

// An answer the process already has is still used: the sidecar of a run whose
// own auto-detection probed shows what that detection saw.
func TestNoNetworkProbesPlanReusesAnAnswerAlreadyHeld(t *testing.T) {
	ResetProbeCache()
	t.Cleanup(ResetProbeCache)
	InjectProbeResult(tagIMDSReachable, true)
	reg := NewRegistry()
	reg.Register("aws", cloudDetector("aws", tagIMDSReachable, true))

	plan := RunPrePlanWith(reg, PrePlan{Argv: []string{"make"}, NoNetworkProbes: true})

	if len(plan.Fire) != 1 || plan.Fire[0].Attestor != "aws" {
		t.Fatalf("fired = %+v, want aws from the held answer", plan.Fire)
	}
}
