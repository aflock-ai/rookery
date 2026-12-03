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
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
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
