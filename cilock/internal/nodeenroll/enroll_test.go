// jade:ring local

package nodeenroll

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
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
	// NODETPM_DEVICE runs these tests on a real TPM (nodetpm's tests do the
	// same): on Windows any non-empty value opens TBS.
	if dev := os.Getenv("NODETPM_DEVICE"); dev != "" {
		tpm, err := nodetpm.OpenDevice(dev)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tpm.Close() })
		return tpm
	}
	return swtpmtest.Open(t, swtpmtest.Binary(t))
}

// fakePlatform is lane D2's protocol from public data only: allowlisted EK,
// MakeCredential to the AK Name, then secret and Certify checks.
type fakePlatform struct {
	tenant   string
	allowEK  [32]byte
	ekPub    tpm2.TPMTPublic
	secret   []byte
	nonce    []byte
	akPub    tpm2.TPMTPublic
	keyPub   tpm2.TPMTPublic
	begins   int
	activate func(nodeevidence.AttestActivateRequest) (int, any)
	// refuseP384, when set, is the error code begin answers (400) for a P-384
	// AK or key: key_algorithm_not_admitted from a platform with P-384 off,
	// invalid_key from one built before P-384 existed.
	refuseP384 string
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
		// The approved EK's public area: judge-api rebuilds it from the DER
		// (nodeattest.ekTemplate); here the test holds it.
		ek := f.ekPub
		akBytes, _ := unb64("ak", req.AKPublicB64)
		keyBytes, _ := unb64("key", req.KeyPublicB64)
		ak, _ := tpm2.Unmarshal[tpm2.TPMTPublic](akBytes)
		key, _ := tpm2.Unmarshal[tpm2.TPMTPublic](keyBytes)
		akAlg, _ := nodetpm.KeyAlgorithm(*ak)
		keyAlg, _ := nodetpm.KeyAlgorithm(*key)
		if f.refuseP384 != "" && (akAlg == nodeevidence.NodeKeyECDSAP384 || keyAlg == nodeevidence.NodeKeyECDSAP384) {
			return http.StatusBadRequest, map[string]string{"error": f.refuseP384}
		}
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
	// The AK's scheme hash: SHA-384 for a P-384 AK (judge-api checkAKSignature).
	h, herr := nodetpm.KeyHashFor(akPub)
	if herr != nil {
		return false
	}
	d := h.New()
	d.Write(attest)
	return err == nil && ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), d.Sum(nil), der)
}

func setup(t *testing.T) (transport.TPM, *fakePlatform, *Client, string) {
	return setupEK(t, nodeevidence.EKKeyRSA2048)
}

// setupEK is a platform on which this TPM's EK of keyType is approved.
func setupEK(t *testing.T, keyType string) (transport.TPM, *fakePlatform, *Client, string) {
	tpm := openSWTPM(t)
	ek, err := nodetpm.CreateEK(tpm, keyType)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := tpm2.Pub(ek.Public)
	der, _ := x509.MarshalPKIXPublicKey(k)
	nodetpm.Flush(tpm, ek)
	f := &fakePlatform{tenant: "t1", allowEK: sha256.Sum256(der), ekPub: ek.Public}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return tpm, f, &Client{BaseURL: srv.URL}, filepath.Join(t.TempDir(), "state")
}

func TestEnrollRegistersAndReusesKeys(t *testing.T) {
	tpm, f, c, dir := setup(t)
	st, err := Enroll(context.Background(), tpm, c, dir, "t1", "")
	if err != nil {
		t.Fatal(err)
	}
	if st.RegistrationGitoid != "gitoid:node-reg-1" || st.TenantID != "t1" || st.RegistrationID != "a1" {
		t.Fatalf("gitoid %q tenant %q registration %q", st.RegistrationGitoid, st.TenantID, st.RegistrationID)
	}
	if saved, err := LoadState(dir); err != nil || saved.RegistrationID != "a1" {
		t.Fatalf("the registration id renewal names is not saved: %+v %v", saved, err)
	}
	again, err := Enroll(context.Background(), tpm, c, dir, "t1", "")
	if err != nil || !bytes.Equal(again.Key.Public, st.Key.Public) || f.begins != 2 {
		// The second run's LoadState also proves the dir and file are owner-only.
		t.Fatalf("re-enroll did not reuse the saved key: %v", err)
	}
}

func TestEnrollFailuresSaveNoRegistration(t *testing.T) {
	tpm, f, c, dir := setup(t)
	if _, err := Enroll(context.Background(), tpm, c, dir, "", ""); err == nil || !strings.Contains(err.Error(), "tenant id") {
		t.Fatalf("empty tenant: %v", err)
	}
	// The EK is approved in t1 only; the server answers any other tenant 404.
	if _, err := Enroll(context.Background(), tpm, c, dir, "t2", ""); err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("EK not approved in this tenant: %v", err)
	}
	st, err := LoadState(dir)
	if err != nil || st == nil || st.RegistrationGitoid != "" {
		t.Fatalf("keys should be saved for retry, with no registration: %+v %v", st, err)
	}
	f.activate = func(nodeevidence.AttestActivateRequest) (int, any) {
		return http.StatusOK, nodeevidence.AttestActivateResponse{}
	}
	if _, err := Enroll(context.Background(), tpm, c, dir, "t1", ""); err == nil {
		t.Fatal("empty registration_gitoid accepted")
	}
	// The registration renewal will name must be the attempt this run
	// activated: missing, or another row's, is refused.
	for _, id := range []string{"", "a2"} {
		f.activate = func(nodeevidence.AttestActivateRequest) (int, any) {
			return http.StatusOK, nodeevidence.AttestActivateResponse{RegistrationID: id, RegistrationGitoid: "gitoid:node-reg-1"}
		}
		if _, err := Enroll(context.Background(), tpm, c, dir, "t1", ""); err == nil {
			t.Fatalf("registration_id %q for attempt a1 accepted", id)
		}
	}
	f.activate = func(nodeevidence.AttestActivateRequest) (int, any) {
		return http.StatusForbidden, map[string]string{"error": "denied"}
	}
	if _, err := Enroll(context.Background(), tpm, c, dir, "t1", ""); err == nil {
		t.Fatal("activate 403 accepted")
	}
	if st, _ := LoadState(dir); st.RegistrationGitoid != "" || st.RegistrationID != "" {
		t.Fatalf("a failed activate saved registration %q (%q)", st.RegistrationGitoid, st.RegistrationID)
	}
}

// An empty state directory is refused before anything resolves it:
// filepath.Abs("") is the working directory, so validation and key loading
// would otherwise judge one path and read or write another.
func TestEmptyStateDirIsRefused(t *testing.T) {
	if _, err := LoadState(""); !errors.Is(err, errEmptyStateDir) {
		t.Fatalf("LoadState(\"\") = %v; want errEmptyStateDir", err)
	}
	wd := t.TempDir()
	t.Chdir(wd)
	if _, err := Enroll(context.Background(), nil, &Client{}, "", "tenant", ""); !errors.Is(err, errEmptyStateDir) {
		t.Fatalf("Enroll with an empty state dir = %v; want errEmptyStateDir", err)
	}
	if _, err := os.Stat(filepath.Join(wd, stateFile)); !os.IsNotExist(err) {
		t.Fatalf("an empty state dir wrote node state into the working directory: %v", err)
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

// A node enrolls with the EK type it is asked for, records it, and keeps
// presenting it: a rerun without the flag uses the recorded type, and a flag
// naming another type is refused before the platform is asked (#24800).
func TestEnrollWithEachEKType(t *testing.T) {
	for _, kt := range []string{nodeevidence.EKKeyRSA2048, nodeevidence.EKKeyECCNistP256, nodeevidence.EKKeyECCNistP384} {
		t.Run(kt, func(t *testing.T) {
			tpm, f, c, dir := setupEK(t, kt)
			st, err := Enroll(context.Background(), tpm, c, dir, "t1", kt)
			if err != nil {
				t.Fatal(err)
			}
			if saved, err := LoadState(dir); err != nil || saved.EKKeyType != kt || st.EKKeyType != kt {
				t.Fatalf("saved EK type %+v, %v; want %s", saved, err, kt)
			}
			if _, err := Enroll(context.Background(), tpm, c, dir, "t1", ""); err != nil || f.begins != 2 {
				t.Fatalf("re-enroll without --ek-type: %v (begins %d)", err, f.begins)
			}
			other := nodeevidence.EKKeyECCNistP384
			if kt == other {
				other = nodeevidence.EKKeyRSA2048
			}
			if _, err := Enroll(context.Background(), tpm, c, dir, "t1", other); err == nil || f.begins != 2 {
				t.Fatalf("re-enroll with --ek-type %s after enrolling %s = %v (begins %d); want a refusal before begin", other, kt, err, f.begins)
			}
		})
	}
}

// A platform that approved the RSA EK refuses a node that presents its ECC
// one: the type the node uses is the one a human approved, or nothing.
func TestEnrollWithAnotherEKTypeThanApprovedIsRefused(t *testing.T) {
	tpm, _, c, dir := setupEK(t, nodeevidence.EKKeyRSA2048)
	if _, err := Enroll(context.Background(), tpm, c, dir, "t1", nodeevidence.EKKeyECCNistP384); err == nil {
		t.Fatal("enroll presented an EK the platform never approved")
	}
	if st, err := LoadState(dir); err != nil || st == nil || st.RegistrationGitoid != "" || st.EKKeyType != "" {
		t.Fatalf("a refused enroll recorded a registration or EK type: %+v, %v", st, err)
	}
}

// A registration recorded before the EK type was kept enrolled with
// rsa-2048; one never registered has no type yet.
func TestEKTypeForRecordedAndLegacyState(t *testing.T) {
	const rsa, p384 = nodeevidence.EKKeyRSA2048, nodeevidence.EKKeyECCNistP384
	for _, c := range []struct {
		name, flag string
		st         *State
		want       string
		refused    bool
	}{
		{"no state, no flag", "", nil, "", false},
		{"no state, flag", p384, nil, p384, false},
		{"keys only", p384, &State{}, p384, false},
		{"legacy registration", "", &State{RegistrationGitoid: "g"}, rsa, false},
		{"legacy registration, rsa flag", rsa, &State{RegistrationGitoid: "g"}, rsa, false},
		{"legacy registration, ecc flag", p384, &State{RegistrationGitoid: "g"}, "", true},
		{"recorded ecc", "", &State{RegistrationGitoid: "g", EKKeyType: p384}, p384, false},
		{"recorded ecc, rsa flag", rsa, &State{RegistrationGitoid: "g", EKKeyType: p384}, "", true},
	} {
		got, err := EKTypeFor(c.flag, c.st)
		if (err != nil) != c.refused || got != c.want {
			t.Errorf("%s: EKTypeFor(%q) = %q, %v; want %q refused=%v", c.name, c.flag, got, err, c.want, c.refused)
		}
	}
}

// A node enrolled with RSA before the type was recorded, on a TPM holding
// only a P-256 certificate, keeps presenting its approved RSA EK; a node
// that never enrolled would choose P-256 there.
func TestSelectEKLegacyEnrollmentKeepsRSAWhateverTheCertificates(t *testing.T) {
	if os.Getenv("NODETPM_DEVICE") != "" {
		t.Skip("defines an NV index that stays behind: simulator only, never a real TPM")
	}
	tpm := openSWTPM(t)
	owner := tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: owner, PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
		NVIndex: 0x01c0000a, NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{OwnerWrite: true, OwnerRead: true, AuthRead: true, NoDA: true, NT: tpm2.TPMNTOrdinary},
		DataSize:   8,
	})}).Execute(tpm); err != nil {
		t.Fatal(err)
	}
	sel, err := SelectEK(tpm, "", &State{RegistrationGitoid: "gitoid:old"})
	if err != nil || sel.KeyType != nodeevidence.EKKeyRSA2048 {
		t.Fatalf("legacy RSA enrollment on a P-256-certified TPM = %+v, %v; want its rsa-2048 EK", sel, err)
	}
	nodetpm.Flush(tpm, sel.EK)
	if _, err := SelectEK(tpm, nodeevidence.EKKeyECCNistP256, &State{RegistrationGitoid: "gitoid:old"}); err == nil {
		t.Fatal("--ek-type ecc-nist-p256 on a legacy RSA enrollment was not refused")
	}
}
