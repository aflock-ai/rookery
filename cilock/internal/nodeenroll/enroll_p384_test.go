// jade:ring local

package nodeenroll

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/google/go-tpm/tpm2"
)

func keyAlgOf(t *testing.T, b nodetpm.Blob) string {
	t.Helper()
	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](b.Public)
	if err != nil {
		t.Fatal(err)
	}
	alg, err := nodetpm.KeyAlgorithm(*pub)
	if err != nil {
		t.Fatal(err)
	}
	return alg
}

// swtpm lists P-384, so a new node's AK and key are P-384 (node-key-p384.md
// slice 3), the platform that admits them registers them, and node.json names
// the algorithm.
func TestEnrollMakesP384KeysWhereTheTPMHasTheCurve(t *testing.T) {
	tpm, f, c, dir := setup(t)
	st, err := Enroll(context.Background(), tpm, c, dir, "t1", "")
	if err != nil {
		t.Fatal(err)
	}
	if a, k := keyAlgOf(t, st.AK), keyAlgOf(t, st.Key); a != nodeevidence.NodeKeyECDSAP384 || k != nodeevidence.NodeKeyECDSAP384 {
		t.Fatalf("ak %s key %s, want both ecdsa-p384", a, k)
	}
	if st.KeyAlgorithm != nodeevidence.NodeKeyECDSAP384 || f.begins != 1 {
		t.Fatalf("recorded %q after %d begins", st.KeyAlgorithm, f.begins)
	}
	saved, err := LoadState(dir)
	if err != nil || saved.KeyAlgorithm != nodeevidence.NodeKeyECDSAP384 {
		t.Fatalf("saved %+v %v", saved, err)
	}
}

// A platform that does not take P-384 (P-384 not turned on, or built before
// it) refuses the begin; a node that has never enrolled then makes P-256 keys
// and enrolls with them, once. The P-256 keys are what node.json keeps, so
// every later run presents them.
func TestEnrollFallsBackToP256WhenThePlatformRefusesP384(t *testing.T) {
	for _, code := range []string{"key_algorithm_not_admitted", "invalid_key"} {
		t.Run(code, func(t *testing.T) {
			tpm, f, c, dir := setup(t)
			f.refuseP384 = code
			st, err := Enroll(context.Background(), tpm, c, dir, "t1", "")
			if err != nil {
				t.Fatal(err)
			}
			if a, k := keyAlgOf(t, st.AK), keyAlgOf(t, st.Key); a != nodeevidence.NodeKeyECDSAP256 || k != nodeevidence.NodeKeyECDSAP256 {
				t.Fatalf("ak %s key %s after the refusal, want both ecdsa-p256", a, k)
			}
			if st.KeyAlgorithm != nodeevidence.NodeKeyECDSAP256 || f.begins != 2 || st.RegistrationGitoid == "" {
				t.Fatalf("recorded %q after %d begins, gitoid %q", st.KeyAlgorithm, f.begins, st.RegistrationGitoid)
			}
			again, err := Enroll(context.Background(), tpm, c, dir, "t1", "")
			if err != nil || keyAlgOf(t, again.Key) != nodeevidence.NodeKeyECDSAP256 || f.begins != 3 {
				t.Fatalf("re-enroll: %v, %d begins", err, f.begins)
			}
		})
	}
}

// Any other refusal is the platform's answer and is returned: no new keys.
func TestEnrollDoesNotFallBackForAnotherRefusal(t *testing.T) {
	tpm, f, c, dir := setup(t)
	f.allowEK = [32]byte{} // the EK is not approved: begin answers not_found
	if _, err := Enroll(context.Background(), tpm, c, dir, "t1", ""); err == nil {
		t.Fatal("enrolled with an unapproved EK")
	}
	if f.begins != 1 {
		t.Fatalf("%d begins, want 1", f.begins)
	}
	saved, err := LoadState(dir)
	if err != nil || saved == nil || keyAlgOf(t, saved.Key) != nodeevidence.NodeKeyECDSAP384 {
		t.Fatalf("the P-384 keys were replaced: %+v %v", saved, err)
	}
}

// The platform registered the P-384 keys but the activate answer was lost:
// node.json has no gitoid yet. A later refusal of P-384 (P-384 turned off
// again) must not replace those keys, since the platform may hold a
// registration naming them. The marker is saved before activate is sent.
func TestALostActivateAnswerNeverLetsTheKeysBeReplaced(t *testing.T) {
	tpm, f, c, dir := setup(t)
	f.activate = func(nodeevidence.AttestActivateRequest) (int, any) {
		return http.StatusInternalServerError, map[string]string{"error": "unavailable"}
	}
	if _, err := Enroll(context.Background(), tpm, c, dir, "t1", ""); err == nil {
		t.Fatal("enrolled through a failed activate")
	}
	saved, err := LoadState(dir)
	if err != nil || saved.RegistrationGitoid != "" || !saved.ActivationSent || keyAlgOf(t, saved.Key) != nodeevidence.NodeKeyECDSAP384 {
		t.Fatalf("after the lost answer: %+v %v", saved, err)
	}
	f.activate, f.refuseP384 = nil, "key_algorithm_not_admitted"
	if _, err := Enroll(context.Background(), tpm, c, dir, "t1", ""); err == nil {
		t.Fatal("enrolled with new keys after an activate that may have registered the old ones")
	}
	again, err := LoadState(dir)
	if err != nil || !bytes.Equal(again.Key.Public, saved.Key.Public) || !bytes.Equal(again.AK.Public, saved.AK.Public) {
		t.Fatalf("the keys an activate was sent for were replaced: %v", err)
	}
}

// Only a TPM that cannot make the template (unsupported curve, hash, scheme
// or value) moves a new node to P-256; any other TPM failure is returned so
// enrollment can be retried with P-384.
func TestOnlyAnUnsupportedTemplateFallsBack(t *testing.T) {
	for err, want := range map[error]bool{
		fmt.Errorf("create key: %w", tpm2.TPMRCCurve):  true,
		fmt.Errorf("create key: %w", tpm2.TPMRCHash):   true,
		fmt.Errorf("create key: %w", tpm2.TPMRCScheme): true,
		fmt.Errorf("create key: %w", tpm2.TPMRCValue):  true,
		fmt.Errorf("create key: %w", tpm2.TPMRCRetry):  false,
		fmt.Errorf("create key: %w", tpm2.TPMRCMemory): false,
		errors.New("i/o timeout"):                      false,
	} {
		if got := unsupportedTemplate(err); got != want {
			t.Errorf("%v: unsupported=%v, want %v", err, got, want)
		}
	}
}

// A node.json kept before key_algorithm was recorded holds P-256 keys, and
// LoadState names them from their public areas.
func TestLoadStateNamesTheAlgorithmOfAnOlderState(t *testing.T) {
	tpm, f, c, dir := setup(t)
	f.refuseP384 = "invalid_key"
	if _, err := Enroll(context.Background(), tpm, c, dir, "t1", ""); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, stateFile)
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, "key_algorithm")
	raw, _ = json.Marshal(m)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := LoadState(dir)
	if err != nil || st.KeyAlgorithm != nodeevidence.NodeKeyECDSAP256 {
		t.Fatalf("loaded %+v %v", st, err)
	}
}

// A node that holds P-384 keys and has enrolled with them is never moved to
// P-256 by a later refusal: its registration names those keys.
func TestAnEnrolledP384NodeKeepsItsKeys(t *testing.T) {
	tpm, f, c, dir := setup(t)
	if _, err := Enroll(context.Background(), tpm, c, dir, "t1", ""); err != nil {
		t.Fatal(err)
	}
	f.refuseP384 = "key_algorithm_not_admitted"
	if _, err := Enroll(context.Background(), tpm, c, dir, "t1", ""); err == nil {
		t.Fatal("an enrolled P-384 node re-enrolled after a refusal")
	}
	saved, err := LoadState(dir)
	if err != nil || keyAlgOf(t, saved.Key) != nodeevidence.NodeKeyECDSAP384 || saved.RegistrationGitoid == "" {
		t.Fatalf("the enrolled node changed: %+v %v", saved, err)
	}
}
