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

//go:build unix

// jade:ring local

package nodestatus

import (
	"crypto"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
)

type fakeTPM struct {
	ek      string
	ekErr   error
	ekAsked *string
	key     NodeKey
	keyErr  error
	signer  crypto.Signer
	signErr error
}

func (f fakeTPM) EKSHA256(enrolled string) (string, string, error) {
	if f.ekAsked != nil {
		*f.ekAsked = enrolled
	}
	return "rsa-2048", f.ek, f.ekErr
}
func (f fakeTPM) ReadNodeKey(nodetpm.Blob) (NodeKey, error) { return f.key, f.keyErr }
func (f fakeTPM) NodeSigner(nodetpm.Blob) (crypto.Signer, func(), error) {
	return f.signer, func() {}, f.signErr
}

var goodTPM = fakeTPM{ek: "ee11", key: NodeKey{SHA256: "kk22", Attributes: []string{"fixedTPM", "sign"}}}

func stateDir(t *testing.T, st *nodeenroll.State) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if st != nil {
		b, _ := json.Marshal(st)
		if err := os.WriteFile(filepath.Join(dir, "node.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func byID(t *testing.T, facts []Fact) map[string]Fact {
	t.Helper()
	m := map[string]Fact{}
	for _, f := range facts {
		m[f.ID] = f
		if f.Means == "" {
			t.Errorf("%s %s has no sentence", f.ID, f.State)
		}
	}
	for _, id := range []string{"tpm", "ek", "node_key", "registration"} {
		if _, ok := m[id]; !ok {
			t.Fatalf("no %s fact in %+v", id, facts)
		}
	}
	return m
}

func TestTPMFactsEnrolledHost(t *testing.T) {
	dir := stateDir(t, &nodeenroll.State{RegistrationGitoid: "gitoid:sha256:cd34", TenantID: "t-7"})
	m := byID(t, TPMFacts("/dev/tpmrm0", goodTPM, nil, dir))
	want := map[string]string{"tpm": StatePresent, "ek": StateRead, "node_key": StateLoaded, "registration": StateRecorded}
	for id, s := range want {
		if m[id].State != s {
			t.Errorf("%s is %s (why %q), want %s", id, m[id].State, m[id].Why, s)
		}
	}
	if v, _ := evidence(m["ek"], "sha256"); v != "ee11" {
		t.Errorf("ek sha256 %q", v)
	}
	if v, _ := evidence(m["node_key"], "sha256"); v != "kk22" {
		t.Errorf("node key sha256 %q: must be the TPM's answer", v)
	}
	if v, _ := evidence(m["registration"], "tenant"); v != "t-7" {
		t.Errorf("tenant %q", v)
	}
	if !strings.Contains(m["registration"].Means, "has not asked the platform") {
		t.Errorf("a recorded registration must not read as platform-confirmed: %q", m["registration"].Means)
	}
}

// A TPM that cannot be opened makes the TPM facts unknown and still reads
// the state file: the registration enroll recorded does not need the TPM.
func TestTPMFactsOpenFailureLeavesOtherFactsRead(t *testing.T) {
	dir := stateDir(t, &nodeenroll.State{RegistrationGitoid: "gitoid:sha256:cd34", TenantID: "t-7"})
	m := byID(t, TPMFacts("/dev/tpmrm0", nil, &fs.PathError{Op: "open", Path: "/dev/tpmrm0", Err: fs.ErrPermission}, dir))
	for _, id := range []string{"tpm", "ek", "node_key"} {
		if m[id].State != StateUnknown || m[id].Why == "" {
			t.Errorf("%s is %s (why %q), want unknown with a reason", id, m[id].State, m[id].Why)
		}
		if _, ok := evidence(m[id], "sha256"); ok {
			t.Errorf("%s has a digest though the TPM was never asked", id)
		}
	}
	if m["registration"].State != StateRecorded {
		t.Errorf("registration is %s, want recorded: it needs no TPM", m["registration"].State)
	}
}

func TestTPMFactsNoDeviceIsAbsent(t *testing.T) {
	m := byID(t, TPMFacts("/dev/tpmrm0", nil, &fs.PathError{Op: "open", Path: "/dev/tpmrm0", Err: fs.ErrNotExist}, stateDir(t, nil)))
	if m["tpm"].State != StateAbsent {
		t.Errorf("tpm is %s, want absent on ENOENT", m["tpm"].State)
	}
}

func TestTPMFactsEKErrorIsUnknown(t *testing.T) {
	tpm := goodTPM
	tpm.ekErr = errors.New("TPM_RC_FAILURE")
	m := byID(t, TPMFacts("/dev/tpmrm0", tpm, nil, stateDir(t, nil)))
	if m["ek"].State != StateUnknown || m["ek"].Why != "TPM_RC_FAILURE" {
		t.Errorf("ek is %s (why %q)", m["ek"].State, m["ek"].Why)
	}
}

func TestTPMFactsNotEnrolled(t *testing.T) {
	for name, dir := range map[string]string{
		"no node.json": stateDir(t, nil),
		"no state dir": filepath.Join(t.TempDir(), "missing"),
	} {
		m := byID(t, TPMFacts("/dev/tpmrm0", goodTPM, nil, dir))
		if m["node_key"].State != StateAbsent || m["registration"].State != StateAbsent {
			t.Errorf("%s: node key %s, registration %s, want absent", name, m["node_key"].State, m["registration"].State)
		}
	}
}

// A state dir others can read is not "not enrolled": it was not read.
func TestTPMFactsUnsafeStateDirIsUnknown(t *testing.T) {
	dir := stateDir(t, &nodeenroll.State{RegistrationGitoid: "g"})
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	m := byID(t, TPMFacts("/dev/tpmrm0", goodTPM, nil, dir))
	for _, id := range []string{"node_key", "registration"} {
		if m[id].State != StateUnknown || !strings.Contains(m[id].Why, "private") {
			t.Errorf("%s is %s (why %q), want unknown naming the mode", id, m[id].State, m[id].Why)
		}
	}
}

func TestTPMFactsKeyThatDoesNotLoad(t *testing.T) {
	tpm := goodTPM
	tpm.keyErr = &KeyLoadError{Err: errors.New("load key: TPM_RC_INTEGRITY")}
	m := byID(t, TPMFacts("/dev/tpmrm0", tpm, nil, stateDir(t, &nodeenroll.State{RegistrationGitoid: "g"})))
	if m["node_key"].State != StateLoadFailed || !strings.Contains(m["node_key"].Why, "INTEGRITY") {
		t.Errorf("node key is %s (why %q), want load-failed with the TPM error", m["node_key"].State, m["node_key"].Why)
	}
}

// A key that loaded but whose public area could not be read did not fail
// to load: status must not say it belongs to another host. It is unknown.
func TestTPMFactsKeyReadFailureAfterLoadIsUnknown(t *testing.T) {
	tpm := goodTPM
	tpm.keyErr = errors.New("read public: TPM_RC_RETRY")
	m := byID(t, TPMFacts("/dev/tpmrm0", tpm, nil, stateDir(t, &nodeenroll.State{RegistrationGitoid: "g"})))
	if m["node_key"].State != StateUnknown || !strings.Contains(m["node_key"].Why, "TPM_RC_RETRY") {
		t.Errorf("node key is %s (why %q), want unknown with the read error", m["node_key"].State, m["node_key"].Why)
	}
	if _, ok := evidence(m["node_key"], "sha256"); ok {
		t.Error("node key has a digest though its public area was not read")
	}
}

func TestTPMFactsEnrollThatDidNotFinish(t *testing.T) {
	m := byID(t, TPMFacts("/dev/tpmrm0", goodTPM, nil, stateDir(t, &nodeenroll.State{})))
	if m["registration"].State != StateIncomplete {
		t.Errorf("registration is %s, want incomplete", m["registration"].State)
	}
}

// The EK fact is read for the type the node enrolled with: a registration
// from before the type was recorded is rsa-2048, and a node that has not
// enrolled lets the TPM choose (#24800).
func TestTPMFactsAsksForTheEnrolledEKType(t *testing.T) {
	for _, c := range []struct {
		st   *nodeenroll.State
		want string
	}{
		{nil, ""},
		{&nodeenroll.State{}, ""},
		{&nodeenroll.State{RegistrationGitoid: "g"}, "rsa-2048"},
		{&nodeenroll.State{RegistrationGitoid: "g", EKKeyType: "ecc-nist-p384"}, "ecc-nist-p384"},
	} {
		asked := "unasked"
		tpm := goodTPM
		tpm.ekAsked = &asked
		m := byID(t, TPMFacts("/dev/tpmrm0", tpm, nil, stateDir(t, c.st)))
		if asked != c.want {
			t.Errorf("state %+v: the EK was asked for %q, want %q", c.st, asked, c.want)
		}
		if v, _ := evidence(m["ek"], KeyEKType); v != "rsa-2048" {
			t.Errorf("the ek fact names key type %q, want the TPM's answer", v)
		}
	}
}

// An unreadable node.json leaves the EK unknown and the TPM unasked: the
// TPM's own choice could be another EK than the one the node enrolled with,
// and status must not print it as the fingerprint to compare.
func TestTPMFactsUnreadableStateLeavesTheEKUnknown(t *testing.T) {
	dir := stateDir(t, &nodeenroll.State{RegistrationGitoid: "g", EKKeyType: "ecc-nist-p384"})
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	asked := "unasked"
	tpm := goodTPM
	tpm.ekAsked = &asked
	m := byID(t, TPMFacts("/dev/tpmrm0", tpm, nil, dir))
	if m["ek"].State != StateUnknown || asked != "unasked" {
		t.Fatalf("ek is %s with the TPM asked for %q; want unknown and unasked", m["ek"].State, asked)
	}
}
