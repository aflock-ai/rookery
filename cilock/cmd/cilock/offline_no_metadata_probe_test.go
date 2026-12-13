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

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/cilock/cli"
)

// An offline run, and a run whose attestor set is the operator's own, asks no
// cloud metadata server where it is (#24880: each run resolved
// metadata.google.internal and dialled 169.254.169.254 from inside an air
// gap). This is the real command over the real detector catalog; the probe
// ledger is the only route to those endpoints, so an entry is a contact.
//
// Each case must get as far as a real run does, or an empty ledger proves
// nothing: a finished run leaves its detection sidecar, and the one case that
// stops earlier stops at step inference, which is the plan under test.
// "--workload auto" is attestor auto-detection beside an explicit -a, so the
// run does not depend on the default attestors working in a test directory.
func TestOfflineRunProbesNoCloudMetadata(t *testing.T) {
	// The sidecar is opt-in since #24940; this test needs it written, both as
	// the proof the run finished and so the detection plan behind it runs.
	t.Setenv("CILOCK_DETECTION_SIDECAR", "1")
	key := offlineTestKey(t)
	auto := []string{"-a", "environment", "--workload", "auto", "--step", "build"}
	for name, args := range map[string][]string{
		"--offline, attestors auto-detected": append([]string{"run", "--offline", "-k", key}, auto...),
		"--platform-url empty":               append([]string{"run", "--platform-url", "", "-k", key}, auto...),
		"--offline beside a platform":        append([]string{"run", "--offline", "--platform-url", "https://platform.example.test", "-k", key}, auto...),
		"explicit attestors, manual workload": {"run", "--platform-url", "", "-k", key, "--step", "build",
			"-a", "environment", "--workload", "manual"},
		"explicit attestors":       {"run", "--offline", "-k", key, "--step", "build", "-a", "environment"},
		"--offline, step inferred": {"run", "--offline", "-k", key, "-a", "environment"},
	} {
		t.Run(name, func(t *testing.T) {
			detection.ResetProbeCache()
			t.Cleanup(detection.ResetProbeCache)
			t.Cleanup(detection.SetProbeDialer(failOffBoxDial(t)))
			root := cli.New()
			var out bytes.Buffer
			root.SetOut(&out)
			root.SetErr(&out)
			outfile := filepath.Join(t.TempDir(), "out.json")
			root.SetArgs(append(args, "-o", outfile, "--", "go", "version"))
			err := root.Execute()
			if reason := offlineRunFellShort(name, err, outfile); reason != "" {
				t.Fatalf("%s\n%s", reason, out.String())
			}
			for _, probe := range detection.ProbesRun() {
				if strings.HasSuffix(probe, "_reachable") {
					t.Errorf("the run contacted a cloud metadata server: %s", probe)
				}
			}
		})
	}
}

// failOffBoxDial is a probe dialer that fails the test on any address that is
// not loopback: a DNS name or a link-local metadata address leaves the box,
// socket_listening's 127.0.0.1 does not. Every probe dials through it with the
// name unresolved, so it sees each DNS query as well as each connect.
func failOffBoxDial(t *testing.T) func(context.Context, string, string) (net.Conn, error) {
	return func(_ context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			t.Errorf("an offline run dialled %s %s", network, addr)
		}
		return nil, errors.New("offline test: no network")
	}
}

// offlineRunFellShort says why a case did not get as far as it must, or "".
func offlineRunFellShort(name string, err error, outfile string) string {
	if name == "--offline, step inferred" {
		// "go version" maps to no step: the refusal is inference's own.
		if err == nil || !strings.Contains(err.Error(), "could not infer a step") {
			return "the run did not stop at step inference: " + fmt.Sprint(err)
		}
		return ""
	}
	if err != nil {
		return "the offline run failed: " + err.Error()
	}
	if _, statErr := os.Stat(outfile + ".detection.json"); statErr != nil {
		return "the run wrote no detection sidecar: " + statErr.Error()
	}
	return ""
}

// offlineTestKey writes a signing key. This file builds under every tag set,
// so it cannot borrow the helper of a file that does not.
func offlineTestKey(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// networkAttestors is every attestor in the catalog that goes to the network
// on its own once attached (#24880): a cloud metadata read, a CI token or JWKS
// fetch, a forge API read, a package index query. Each detector.yaml says
// network: true. aws is built only with -tags aws_attestors.
var networkAttestors = []string{"aws", "gcp-iit", "github", "gitlab", "github-review", "gitlab-review", "pip-install"}

// Every network attestor's detector says so, and the registry marks no other.
func TestNetworkAttestorsAreMarked(t *testing.T) {
	all, errs := detection.Default().LookupAll()
	for name, err := range errs {
		t.Errorf("detector %s does not parse: %v", name, err)
	}
	for _, name := range networkAttestors {
		d, ok := all[name]
		if !ok {
			if name != "aws" {
				t.Errorf("network attestor %s has no detector registered", name)
			}
			continue
		}
		if !d.Network {
			t.Errorf("detector %s goes to the network but is not network: true", name)
		}
	}
	for name, d := range all {
		if d.Network && !slices.Contains(networkAttestors, name) {
			t.Errorf("detector %s is network: true but not in networkAttestors; add it here", name)
		}
	}
}

// An offline run inside a CI job auto-attaches none of them: not the CI
// context attestor (its token and JWKS fetch), not the review attestors, not
// pip-install (its PyPI query), and it asks no metadata server.
func TestOfflineAutoDetectionAttachesNoNetworkAttestor(t *testing.T) {
	detection.ResetProbeCache()
	t.Cleanup(detection.ResetProbeCache)
	wd := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wd, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wd, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	envs := map[string]map[string]string{
		"github": {"CI": "true", "GITHUB_ACTIONS": "true", "GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "acme/app",
			"ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.example", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "t"},
		"gitlab": {"CI": "true", "GITLAB_CI": "true", "CI_SERVER_URL": "https://gitlab.example",
			"CI_API_V4_URL": "https://gitlab.example/api/v4", "GITLAB_REVIEW_TOKEN": "t"},
	}
	argv := []string{"pip", "install", "requests"}
	restore := detection.SetProbeDialer(failOffBoxDial(t))
	for ci, env := range envs {
		for _, a := range cli.DetectCatalogAttestorsOfflineIn(argv, wd, env) {
			if slices.Contains(networkAttestors, a) {
				t.Errorf("an offline run in %s auto-attached %s, which goes to the network", ci, a)
			}
		}
	}
	restore()
	if ran := detection.ProbesRun(); len(ran) != 0 {
		t.Errorf("offline detection ran probes: %v", ran)
	}

	// Online, the same cases attach them, so the offline result above is the
	// switch at work. The cloud answers are injected: this test dials nothing.
	for _, probe := range []string{"imds_reachable", "gcp_metadata_reachable", "azure_metadata_reachable"} {
		detection.InjectProbeResult(probe, false)
	}
	for ci, env := range envs {
		online := cli.DetectCatalogAttestorsIn(argv, wd, env)
		for _, want := range []string{ci, ci + "-review", "pip-install"} {
			if !slices.Contains(online, want) {
				t.Errorf("%s online attaches %v, not %s; the case does not reach the attestor it tests", ci, online, want)
			}
		}
	}
}
