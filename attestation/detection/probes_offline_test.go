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
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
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

// failOnDial installs a probe dialer that fails the test on any address that
// is not loopback. socket_listening dials 127.0.0.1, which never leaves the
// box; a DNS name or a link-local address does.
func failOnDial(t *testing.T) {
	t.Helper()
	restore := SetProbeDialer(func(_ context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			t.Errorf("an offline plan dialled %s %s", network, addr)
		}
		return nil, errors.New("offline test: no network")
	})
	t.Cleanup(restore)
}

// Every metadata probe dials through the dialer SetProbeDialer swaps, with
// the name unresolved, so a failing dialer sees each DNS query and each dial.
// Without this, failOnDial staying silent would prove nothing.
func TestMetadataProbesDialThroughTheSwappableDialer(t *testing.T) {
	var mu sync.Mutex
	var dialled []string
	t.Cleanup(SetProbeDialer(func(_ context.Context, _, addr string) (net.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		dialled = append(dialled, addr)
		return nil, errors.New("recorded")
	}))
	for _, probe := range []probeFn{probeIMDSReachable, probeGCPMetadataReachable, probeAzureMetadataReachable} {
		if ok, _ := probe(context.Background()); ok {
			t.Fatal("a probe whose dial failed reported reachable")
		}
	}
	slices.Sort(dialled)
	want := []string{"169.254.169.254:80", "169.254.169.254:80", "metadata.google.internal:80"}
	if !slices.Equal(dialled, want) {
		t.Fatalf("probes dialled %v, want %v", dialled, want)
	}
}

func networkDetector(name, predicate string) []byte {
	return []byte(fmt.Sprintf("apiVersion: cilock.detection/v0.1\nname: %s\ndescription: test\ncategory: [ci-context]\nnetwork: true\npre:\n  match:\n    %s\n", name, predicate))
}

// An offline plan neither evaluates nor fires a network: true detector, so an
// offline run auto-attaches no attestor that goes to the network on its own,
// whatever its gate reads; and no probe of any detector dials off the box.
func TestOfflinePlanSkipsNetworkDetectorsAndDialsNothing(t *testing.T) {
	ResetProbeCache()
	t.Cleanup(ResetProbeCache)
	failOnDial(t)
	reg := NewRegistry()
	reg.Register("ci-token", networkDetector("ci-token", "env_set: CI_TOKEN_URL"))
	reg.Register("cloud", networkDetector("cloud", "imds_reachable: true"))
	reg.Register("local", []byte("apiVersion: cilock.detection/v0.1\nname: local\ndescription: test\ncategory: [build]\npre:\n  match:\n    env_set: CI_TOKEN_URL\n"))
	for _, p := range []string{tagIMDSReachable, tagGCPMetadataReachable, tagAzureMetadataReachable} {
		reg.Register(p+"-off", cloudDetector(p+"-off", p, false))
	}
	env := map[string]string{"CI_TOKEN_URL": "https://token.example"}

	plan := RunPrePlanWith(reg, PrePlan{Argv: []string{"make"}, Env: env, Offline: true})

	fired := make([]string, 0, len(plan.Fire))
	for _, f := range plan.Fire {
		fired = append(fired, f.Attestor)
	}
	if !slices.Equal(fired, []string{"local"}) {
		t.Fatalf("offline plan fired %v, want only the local detector", fired)
	}
	causes := map[string]string{}
	for _, s := range plan.Skip {
		causes[s.Attestor] = s.Cause
	}
	for _, name := range []string{"ci-token", "cloud"} {
		if causes[name] != CauseOffline {
			t.Errorf("%s skipped under %q, want %q", name, causes[name], CauseOffline)
		}
	}
	if ran := ProbesRun(); len(ran) != 0 {
		t.Errorf("an offline plan ran probes: %v", ran)
	}

	// The same registry online fires the network detector: the skip above is
	// the offline switch, not a detector that never matches.
	online := RunPrePlanWith(reg, PrePlan{Argv: []string{"make"}, Env: env, NoNetworkProbes: true})
	if !slices.ContainsFunc(online.Fire, func(f FireDecision) bool { return f.Attestor == "ci-token" }) {
		t.Errorf("online plan did not fire ci-token: %+v", online.Fire)
	}
}
