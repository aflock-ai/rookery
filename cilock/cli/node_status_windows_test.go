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

// jade:ring local

package cli

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/aflock-ai/rookery/cilock/internal/nodestatus"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
)

type winFakeTPM struct{}

func (winFakeTPM) EKSHA256(string) (string, string, error) { return "rsa-2048", "ee11", nil }
func (winFakeTPM) ReadNodeKey(nodetpm.Blob) (nodestatus.NodeKey, error) {
	return nodestatus.NodeKey{}, errors.New("not asked")
}
func (winFakeTPM) NodeSigner(nodetpm.Blob) (crypto.Signer, func(), error) {
	return nil, func() {}, errors.New("not asked")
}

func winStates(facts []nodestatus.Fact) map[string]string {
	m := map[string]string{}
	for _, f := range facts {
		m[f.ID] = f.State
	}
	return m
}

// Status on Windows reads the TPM through TBS: a TPM prints the EK an approver
// compares; TBS saying there is no TPM 2.0 is the absent TPM; any other open
// failure (access denied) stays unknown and is never reported as absent.
func TestWindowsNodeStatusFacts(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "cilockd", "node")
	cases := map[string]struct {
		open        func(string) (nodestatus.TPM, func(), error)
		tpm, ek     string
		verdict     string
		wantCompare bool
	}{
		"a TPM, not enrolled": {
			open: func(string) (nodestatus.TPM, func(), error) { return winFakeTPM{}, func() {}, nil },
			tpm:  nodestatus.StatePresent, ek: nodestatus.StateRead, verdict: "Not enrolled: 2 parts", wantCompare: true,
		},
		"no TPM 2.0": {
			open: func(string) (nodestatus.TPM, func(), error) {
				return nil, nil, fmt.Errorf("%w: %w", nodetpm.ErrNoTPM, errors.New("tbs: TPM not found"))
			},
			tpm: nodestatus.StateAbsent, ek: nodestatus.StateUnknown, verdict: "No TPM 2.0 is reachable through TBS",
		},
		"access denied": {
			open: func(string) (nodestatus.TPM, func(), error) {
				return nil, nil, fmt.Errorf("open TBS: %w", windows.ERROR_ACCESS_DENIED)
			},
			tpm: nodestatus.StateUnknown, ek: nodestatus.StateUnknown, verdict: "Not enrolled: 2 parts",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			facts := windowsStatusFacts("tbs", missing, c.open)
			got := winStates(facts)
			if got[nodestatus.IDTPM] != c.tpm || got[nodestatus.IDEK] != c.ek ||
				got[nodestatus.IDNodeKey] != nodestatus.StateAbsent || got[nodestatus.IDRegistration] != nodestatus.StateAbsent {
				t.Fatalf("states %v; want tpm %s, ek %s, node key and registration absent", got, c.tpm, c.ek)
			}
			var b bytes.Buffer
			if err := writeWindowsNodeStatus(&b, facts, time.Now(), `HOST\builder (S-1-5-21-1-2-3-1001)`); err != nil {
				t.Fatal(err)
			}
			out := b.String()
			if !strings.Contains(out, "\n"+c.verdict) || strings.Contains(out, "Ready to launch") {
				t.Fatalf("want verdict %q and no launch claim, got:\n%s", c.verdict, out)
			}
			if strings.Contains(out, "compare this EK") != c.wantCompare || strings.Contains(out, "systemd") {
				t.Fatalf("compare line want %v, got:\n%s", c.wantCompare, out)
			}
		})
	}
}

// The real command on this host: whatever TBS answers (hosted runners have
// no TPM), status prints a report naming the account and never fails or
// claims a launch.
func TestWindowsNodeStatusOnThisHost(t *testing.T) {
	var b bytes.Buffer
	o := nodeStatusOptions{device: defaultTPMDevice, stateDir: filepath.Join(t.TempDir(), "cilockd", "node")}
	if err := runNodeStatus(context.Background(), &b, o); err != nil {
		t.Fatalf("runNodeStatus: %v", err)
	}
	out := b.String()
	t.Logf("%s", out)
	if !strings.HasPrefix(out, "cilock node status   (read ") || !strings.Contains(out, "(S-1-") ||
		!strings.Contains(out, "\nek sha256") || strings.Contains(out, "Ready to launch") {
		t.Fatalf("got:\n%s", out)
	}
}
