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

//go:build linux

// jade:ring local

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/nodeinstall"
	"github.com/aflock-ai/rookery/cilock/internal/nodestatus"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// The installed template and rule match only the bytes this cilock carries,
// and the template's digest is the published one.
func TestHostFactsJudgeTheInstalledFiles(t *testing.T) {
	root := t.TempDir()
	for p, body := range map[string]string{nodeunit.TemplatePath: nodeunit.Template, nodeinstall.PolkitRulePath: nodeinstall.PolkitRule} {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(full, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	facts := hostFacts(nodestatus.Reader{Root: root, RootUID: os.Getuid()})
	want := map[string]string{"template": nodestatus.StateMatches, "polkit": nodestatus.StateMatches, "agents": nodestatus.StateAbsent, "node_sock": nodestatus.StateAbsent}
	if len(facts) != len(want) {
		t.Fatalf("%d facts, want %d", len(facts), len(want))
	}
	for _, f := range facts {
		if f.State != want[f.ID] {
			t.Errorf("%s is %s (why %q), want %s", f.ID, f.State, f.Why, want[f.ID])
		}
	}
	for _, it := range facts[0].Evidence {
		if it.Key == "published" && it.Value != "yes" {
			t.Errorf("the installed template is not the published one: %s", it.Value)
		}
	}
}

// A TPM that cannot be opened no longer fails the command: its facts are
// unknown, the host facts are still read, and no EK comparison is offered.
func TestStatusWithoutATPMStillReportsTheHost(t *testing.T) {
	r := nodestatus.Reader{Root: t.TempDir(), RootUID: os.Getuid()}
	noTPM := func(string) (nodestatus.TPM, func(), error) {
		return nil, nil, &os.PathError{Op: "open", Path: "/dev/tpmrm0", Err: syscall.EACCES}
	}
	facts := statusFacts(r, "/dev/tpmrm0", filepath.Join(t.TempDir(), "state"), noTPM,
		platformAsker(context.Background(), nodeStatusOptions{platformURL: "https://platform.example"}))
	states := map[string]string{}
	for _, f := range facts {
		states[f.ID] = f.State
	}
	for id, want := range map[string]string{"tpm": nodestatus.StateUnknown, "ek": nodestatus.StateUnknown, "template": nodestatus.StateAbsent, "node_sock": nodestatus.StateAbsent, "platform": nodestatus.StateUnknown} {
		if states[id] != want {
			t.Errorf("%s is %q, want %s", id, states[id], want)
		}
	}
	var out bytes.Buffer
	if err := writeNodeStatus(&out, facts, false, true); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "get-instance-tpm-ek-pub") {
		t.Error("the AWS comparison was printed without an EK to compare")
	}
	out.Reset()
	if err := writeNodeStatus(&out, []nodestatus.Fact{{ID: "ek", State: nodestatus.StateRead}}, false, true); err != nil || !strings.Contains(out.String(), "get-instance-tpm-ek-pub") {
		t.Errorf("a read EK on EC2 must come with the AWS comparison: %v\n%s", err, out.String())
	}
}

// The AWS command compares a NitroTPM's EK with what EC2 reports; on any
// other host it names an instance that does not exist. Off EC2 a read EK is
// compared with the approval page instead.
func TestStatusOffersTheAWSComparisonOnlyOnEC2(t *testing.T) {
	ek := []nodestatus.Fact{{ID: "ek", State: nodestatus.StateRead}}
	var out bytes.Buffer
	if err := writeNodeStatus(&out, ek, false, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "aws ec2") {
		t.Errorf("the AWS comparison was printed off EC2:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "approval page") {
		t.Errorf("off EC2 the EK must be compared with the approval page:\n%s", out.String())
	}

	for vendor, want := range map[string]bool{
		"Amazon EC2\n": true, "Amazon EC2": true, "Micro-Star International Co., Ltd.\n": false,
		"QEMU\n": false, "amazon ec2\n": false, "": false, "Amazon EC2 \n": false,
	} {
		root := t.TempDir()
		dmi := filepath.Join(root, "sys/class/dmi/id")
		if err := os.MkdirAll(dmi, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dmi, "sys_vendor"), []byte(vendor), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := onEC2(root); got != want {
			t.Errorf("sys_vendor %q: onEC2 %v, want %v", vendor, got, want)
		}
	}
	if onEC2(t.TempDir()) {
		t.Error("an unreadable sys_vendor reads as EC2")
	}
}

// On EC2 the AWS comparison names the EK type status read, in EC2's own
// spelling; a P-256 EK, which EC2 does not report, is compared with the
// approval page instead (#24800).
func TestStatusAWSComparisonNamesTheEKType(t *testing.T) {
	for kt, want := range map[string]string{
		"": "--key-type rsa-2048 ", "rsa-2048": "--key-type rsa-2048 ", "ecc-nist-p384": "--key-type ecc-sec-p384 ", "ecc-nist-p256": "approval page",
	} {
		f := nodestatus.Fact{ID: "ek", State: nodestatus.StateRead}
		if kt != "" {
			f.Evidence = []nodestatus.Item{{Key: nodestatus.KeyEKType, Value: kt}}
		}
		var out bytes.Buffer
		if err := writeNodeStatus(&out, []nodestatus.Fact{f}, false, true); err != nil || !strings.Contains(out.String(), want) {
			t.Errorf("ek type %q on EC2: want %q in\n%s (%v)", kt, want, out.String(), err)
		}
	}
}
