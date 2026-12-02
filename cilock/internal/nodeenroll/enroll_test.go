// jade:ring local

package nodeenroll

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/aflock-ai/rookery/cilock/internal/swtpmtest"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func openSWTPM(t *testing.T) transport.TPM {
	t.Helper()
	return swtpmtest.Open(t, swtpmtest.Binary(t))
}

// fakePlatform is lane D2's protocol from public data only: allowlisted EK,
// MakeCredential to the AK Name, then secret and Certify checks.
type fakePlatform struct {
	tenant   string
	allowEK  [32]byte
	secret   []byte
	nonce    []byte
	akPub    tpm2.TPMTPublic
	keyPub   tpm2.TPMTPublic
	begins   int
	activate func(nodeevidence.AttestActivateRequest) (int, any)
}

func (f *fakePlatform) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	status, body := f.handle(r)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// strictJSON decodes the body as judge-api's handlers read it, refusing any
// field the wire type does not name: a body that carries the tenant is a
// client speaking a contract the platform does not.
func strictJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func (f *fakePlatform) handle(r *http.Request) (int, any) {
	// judge-api reads the tenant from ?tenant_id= on both doors and answers
	// a request without it like a miss (handlers_node_attest.go).
	if r.URL.Query().Get(nodeevidence.QueryTenantID) != f.tenant {
		return http.StatusNotFound, map[string]string{"error": "not_found"}
	}
	switch r.URL.Path {
	case PathBegin:
		f.begins++
		var req nodeevidence.AttestBeginRequest
		if err := strictJSON(r, &req); err != nil {
			return http.StatusBadRequest, map[string]string{"error": "invalid_body"}
		}
		ekDER, _ := unb64("ek", req.EKPublicDERB64)
		if sha256.Sum256(ekDER) != f.allowEK {
			return http.StatusNotFound, map[string]string{"error": "not_found"}
		}
		k, _ := x509.ParsePKIXPublicKey(ekDER)
		ek := tpm2.RSAEKTemplate
		ek.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: k.(*rsa.PublicKey).N.Bytes()})
		akBytes, _ := unb64("ak", req.AKPublicB64)
		keyBytes, _ := unb64("key", req.KeyPublicB64)
		ak, _ := tpm2.Unmarshal[tpm2.TPMTPublic](akBytes)
		key, _ := tpm2.Unmarshal[tpm2.TPMTPublic](keyBytes)
		f.akPub, f.keyPub = *ak, *key
		name, _ := tpm2.ObjectName(ak)
		enc, _ := tpm2.ImportEncapsulationKey(&ek)
		f.secret, f.nonce = make([]byte, 32), make([]byte, 32)
		_, _ = rand.Read(f.secret)
		_, _ = rand.Read(f.nonce)
		blob, seed, _ := tpm2.CreateCredential(rand.Reader, enc, name.Buffer, f.secret)
		return http.StatusOK, nodeevidence.AttestBeginResponse{AttemptID: "a1", CredentialBlobB64: b64(blob), EncryptedSeedB64: b64(seed), CertifyNonceB64: b64(f.nonce)}
	case PathActivate:
		var req nodeevidence.AttestActivateRequest
		if err := strictJSON(r, &req); err != nil {
			return http.StatusBadRequest, map[string]string{"error": "invalid_body"}
		}
		if f.activate != nil {
			return f.activate(req)
		}
		secret, _ := unb64("secret", req.SecretB64)
		attest, _ := unb64("attest", req.CertifyAttestB64)
		sig, _ := unb64("sig", req.CertifySigB64)
		if !bytes.Equal(secret, f.secret) || !certifyOK(f.akPub, f.keyPub, f.nonce, attest, sig) {
			return http.StatusForbidden, map[string]string{"error": "denied"}
		}
		return http.StatusOK, nodeevidence.AttestActivateResponse{RegistrationID: req.AttemptID, RegistrationGitoid: "gitoid:node-reg-1"}
	}
	return http.StatusNotFound, nil
}

func certifyOK(akPub, keyPub tpm2.TPMTPublic, nonce, attest, sig []byte) bool {
	a, err := tpm2.Unmarshal[tpm2.TPMSAttest](attest)
	if err != nil || !bytes.Equal(a.ExtraData.Buffer, nonce) {
		return false
	}
	info, err := a.Attested.Certify()
	want, _ := tpm2.ObjectName(&keyPub)
	if err != nil || !bytes.Equal(info.Name.Buffer, want.Buffer) {
		return false
	}
	s, err := tpm2.Unmarshal[tpm2.TPMTSignature](sig)
	if err != nil {
		return false
	}
	der, err := nodetpm.ECDSASignatureDER(*s)
	pub, _ := tpm2.Pub(akPub)
	d := sha256.Sum256(attest)
	return err == nil && ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), d[:], der)
}

func setup(t *testing.T) (transport.TPM, *fakePlatform, *Client, string) {
	tpm := openSWTPM(t)
	ek, err := nodetpm.CreateEK(tpm, nodeevidence.EKKeyRSA2048)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := tpm2.Pub(ek.Public)
	der, _ := x509.MarshalPKIXPublicKey(k)
	nodetpm.Flush(tpm, ek)
	f := &fakePlatform{tenant: "t1", allowEK: sha256.Sum256(der)}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return tpm, f, &Client{BaseURL: srv.URL}, filepath.Join(t.TempDir(), "state")
}

func TestEnrollRegistersAndReusesKeys(t *testing.T) {
	tpm, f, c, dir := setup(t)
	st, err := Enroll(context.Background(), tpm, c, dir, "t1")
	if err != nil {
		t.Fatal(err)
	}
	if st.RegistrationGitoid != "gitoid:node-reg-1" || st.TenantID != "t1" || st.RegistrationID != "a1" {
		t.Fatalf("gitoid %q tenant %q registration %q", st.RegistrationGitoid, st.TenantID, st.RegistrationID)
	}
	if saved, err := LoadState(dir); err != nil || saved.RegistrationID != "a1" {
		t.Fatalf("the registration id renewal names is not saved: %+v %v", saved, err)
	}
	again, err := Enroll(context.Background(), tpm, c, dir, "t1")
	if err != nil || !bytes.Equal(again.Key.Public, st.Key.Public) || f.begins != 2 {
		// The second run's LoadState also proves the dir and file are owner-only.
		t.Fatalf("re-enroll did not reuse the saved key: %v", err)
	}
}

func TestEnrollFailuresSaveNoRegistration(t *testing.T) {
	tpm, f, c, dir := setup(t)
	if _, err := Enroll(context.Background(), tpm, c, dir, ""); err == nil || !strings.Contains(err.Error(), "tenant id") {
		t.Fatalf("empty tenant: %v", err)
	}
	// The EK is approved in t1 only; the server answers any other tenant 404.
	if _, err := Enroll(context.Background(), tpm, c, dir, "t2"); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("EK not approved in this tenant: %v", err)
	}
	st, err := LoadState(dir)
	if err != nil || st == nil || st.RegistrationGitoid != "" {
		t.Fatalf("keys should be saved for retry, with no registration: %+v %v", st, err)
	}
	f.activate = func(nodeevidence.AttestActivateRequest) (int, any) {
		return http.StatusOK, nodeevidence.AttestActivateResponse{}
	}
	if _, err := Enroll(context.Background(), tpm, c, dir, "t1"); err == nil {
		t.Fatal("empty registration_gitoid accepted")
	}
	// The registration renewal will name must be the attempt this run
	// activated: missing, or another row's, is refused.
	for _, id := range []string{"", "a2"} {
		f.activate = func(nodeevidence.AttestActivateRequest) (int, any) {
			return http.StatusOK, nodeevidence.AttestActivateResponse{RegistrationID: id, RegistrationGitoid: "gitoid:node-reg-1"}
		}
		if _, err := Enroll(context.Background(), tpm, c, dir, "t1"); err == nil {
			t.Fatalf("registration_id %q for attempt a1 accepted", id)
		}
	}
	f.activate = func(nodeevidence.AttestActivateRequest) (int, any) {
		return http.StatusForbidden, map[string]string{"error": "denied"}
	}
	if _, err := Enroll(context.Background(), tpm, c, dir, "t1"); err == nil {
		t.Fatal("activate 403 accepted")
	}
	if st, _ := LoadState(dir); st.RegistrationGitoid != "" || st.RegistrationID != "" {
		t.Fatalf("a failed activate saved registration %q (%q)", st.RegistrationGitoid, st.RegistrationID)
	}
}

func TestStateMustBePrivate(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o755) // a failed chmod leaves 0700, which fails below
	if _, err := LoadState(dir); err == nil {
		t.Fatal("0755 state dir accepted")
	}
	_ = os.Chmod(dir, 0o700)
	_ = os.WriteFile(filepath.Join(dir, stateFile), []byte("{}"), 0o644) // a failed write leaves nothing to refuse, and fails below
	if _, err := LoadState(dir); err == nil {
		t.Fatal("0644 state file accepted")
	}
}
