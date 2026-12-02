// Package nodeenroll enrolls an ALPS 2 node (plan alps2-linux-v5.md §4.1 steps
// 4 to 8) and keeps its TPM key blobs and registration in a private directory.
package nodeenroll

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence/attestclient"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// PathBegin and PathActivate are the platform's node attest doors. The wire
// shapes and the HTTP client are nodeevidence's, shared with judge-api's
// handler tests: the tenant travels in ?tenant_id=, never in a body.
const PathBegin, PathActivate = nodeevidence.PathAttestBegin, nodeevidence.PathAttestActivate

// State is what the node keeps between runs. Anyone who can read the blobs and
// open the TPM can sign as the node, so the directory must be owner-only.
type State struct {
	AK                 nodetpm.Blob `json:"ak"`
	Key                nodetpm.Blob `json:"key"`
	RegistrationGitoid string       `json:"registration_gitoid,omitempty"`
	TenantID           string       `json:"tenant_id,omitempty"`
	// RegistrationID is the registration row a principal renewal names
	// (#14972). A node enrolled before it was kept has none until it
	// enrolls again.
	RegistrationID string `json:"registration_id,omitempty"`
	// EKKeyType is the nodeevidence ek.key_type of the EK this node enrolled
	// with (#24800). A registration recorded before it was kept enrolled
	// with rsa-2048, the only EK nodes then used.
	EKKeyType string `json:"ek_key_type,omitempty"`
}

// EKType is the EK type this node must keep presenting: the one it enrolled
// with, or "" when it has not enrolled, so the TPM's certificates or a flag
// may choose. st may be nil.
func (st *State) EKType() string {
	switch {
	case st == nil:
		return ""
	case st.EKKeyType != "":
		return st.EKKeyType
	case st.RegistrationGitoid != "":
		return nodeevidence.EKKeyRSA2048
	}
	return ""
}

// EKTypeFor is the EK type to ask the TPM for: the one st enrolled with, or
// flag ("" lets the TPM's certificates choose). A flag naming another type
// than the enrolled one is refused: the EK a human approved must be the EK
// the node presents.
func EKTypeFor(flag string, st *State) (string, error) {
	enrolled := st.EKType()
	if enrolled != "" && flag != "" && flag != enrolled {
		return "", fmt.Errorf("this node enrolled with its %s EK; --ek-type %s would present another EK. Leave --ek-type out, or enroll again from an empty state directory", enrolled, flag)
	}
	if enrolled != "" {
		return enrolled, nil
	}
	return flag, nil
}

const stateFile = "node.json"

// LoadState reads dir/node.json: (nil, nil) only when it does not exist, an
// error when dir or the file is a symlink or reachable by group or other.
func LoadState(dir string) (*State, error) {
	if err := checkPrivate(dir); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, stateFile)
	if err := checkPrivate(p); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p) // #nosec G304 -- operator-chosen state dir, mode checked above
	if err != nil {
		return nil, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("parse %s: %w", p, err)
	}
	return &st, nil
}

func checkPrivate(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s (mode %v) must be a non-symlink private to its owner (0700 dir, 0600 file)", p, fi.Mode())
	}
	return nil
}

// saveState writes a temp file (CreateTemp makes it 0600) and renames it in.
func saveState(dir string, st *State) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".node-*.json")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(b)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, stateFile))
}

// Client names the platform. attestclient.Client does the talking:
// https, or http to a loopback address, and no redirect followed.
type Client struct{ BaseURL string }

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func unb64(field, s string) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, fmt.Errorf("server field %s is not non-empty base64", field)
	}
	return b, nil
}

// loadKeys loads (creating and saving on first run) the AK and signing key. It
// flushes the SRK: swtpm has three object slots and the caller needs one more.
func loadKeys(tpm transport.TPM, dir string) (st *State, ak, key *nodetpm.Object, err error) {
	if st, err = LoadState(dir); err != nil {
		return nil, nil, nil, err
	}
	srk, err := nodetpm.CreateSRK(tpm)
	if err != nil {
		return nil, nil, nil, err
	}
	defer nodetpm.Flush(tpm, srk)
	if st == nil {
		akb, err1 := nodetpm.CreateKey(tpm, srk, nodetpm.AKTemplate())
		keyb, err2 := nodetpm.CreateKey(tpm, srk, nodetpm.SigningKeyTemplate())
		if err = errors.Join(err1, err2); err != nil {
			return nil, nil, nil, err
		}
		st = &State{AK: *akb, Key: *keyb}
		if err = saveState(dir, st); err != nil {
			return nil, nil, nil, err
		}
	}
	if ak, err = nodetpm.Load(tpm, srk, &st.AK); err != nil {
		return nil, nil, nil, err
	}
	if key, err = nodetpm.Load(tpm, srk, &st.Key); err != nil {
		nodetpm.Flush(tpm, ak)
		return nil, nil, nil, err
	}
	return st, ak, key, nil
}

// Enroll registers this TPM with the platform. Keys are created and saved
// before any network call, so a retry after a failed begin or activate reuses
// them; the registration is saved only after a successful activate. tenantID,
// the tenant a human approved the EK in, is the ?tenant_id= lookup scope on
// both begin and activate; judge-api answers a request without it 404.
// ekType is the operator's --ek-type, "" to let EKTypeFor and the TPM's
// certificates choose; the type used is recorded with the registration.
func Enroll(ctx context.Context, tpm transport.TPM, c *Client, dir, tenantID, ekType string) (*State, error) {
	if tenantID == "" {
		return nil, errors.New("nodeenroll: tenant id is required (the tenant the EK was approved in)")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	st, ak, key, err := loadKeys(tpm, dir)
	if err != nil {
		return nil, err
	}
	defer nodetpm.Flush(tpm, ak)
	defer nodetpm.Flush(tpm, key)
	sel, err := SelectEK(tpm, ekType, st)
	if err != nil {
		return nil, err
	}
	ek := sel.EK
	defer nodetpm.Flush(tpm, ek)
	ekKey, err := tpm2.Pub(ek.Public)
	if err != nil {
		return nil, err
	}
	ekDER, err := x509.MarshalPKIXPublicKey(ekKey)
	if err != nil {
		return nil, err
	}

	wire := &attestclient.Client{BaseURL: c.BaseURL, TenantID: tenantID}
	begin, err := wire.Begin(ctx, nodeevidence.AttestBeginRequest{
		EKPublicDERB64: b64(ekDER), AKPublicB64: b64(st.AK.Public), KeyPublicB64: b64(st.Key.Public),
	})
	if err != nil {
		return nil, err
	}
	blob, err1 := unb64("credential_blob_b64", begin.CredentialBlobB64)
	seed, err2 := unb64("encrypted_seed_b64", begin.EncryptedSeedB64)
	nonce, err3 := unb64("certify_nonce_b64", begin.CertifyNonceB64)
	if err = errors.Join(err1, err2, err3); err != nil {
		return nil, err
	}
	if begin.AttemptID == "" || len(nonce) > 64 {
		return nil, errors.New("server begin response: missing attempt_id or nonce over 64 bytes")
	}
	secret, err := nodetpm.ActivateCredential(tpm, ak, ek, blob, seed)
	if err != nil {
		return nil, err
	}
	attest, sig, err := nodetpm.Certify(tpm, key, ak, nonce)
	if err != nil {
		return nil, err
	}
	act, err := wire.Activate(ctx, nodeevidence.AttestActivateRequest{
		AttemptID: begin.AttemptID, SecretB64: b64(secret), CertifyAttestB64: b64(attest), CertifySigB64: b64(sig),
	})
	if err != nil {
		return nil, err
	}
	if err := checkActivated(act, begin.AttemptID); err != nil {
		return nil, err
	}
	st.RegistrationGitoid, st.TenantID, st.RegistrationID, st.EKKeyType = act.RegistrationGitoid, tenantID, act.RegistrationID, sel.KeyType
	return st, saveState(dir, st)
}

// SelectEK creates the EK this node presents, the same for setup, status
// and enroll: the one it enrolled with (nodetpm.EnrolledEK, which needs no
// certificate, since a human approved it), else the one flag and the TPM's
// certificates choose (nodetpm.SelectEK). st may be nil.
func SelectEK(tpm transport.TPM, flag string, st *State) (*nodetpm.SelectedEK, error) {
	kt, err := EKTypeFor(flag, st)
	if err != nil {
		return nil, err
	}
	if st.EKType() != "" {
		return nodetpm.EnrolledEK(tpm, kt)
	}
	return nodetpm.SelectEK(tpm, kt)
}

// checkActivated admits an activate answer only when it names a registration
// gitoid and, as registration_id, the attempt this run activated: the row a
// principal renewal will name.
func checkActivated(act *nodeevidence.AttestActivateResponse, attemptID string) error {
	if act.RegistrationGitoid == "" {
		return errors.New("server activate response: empty registration_gitoid")
	}
	if act.RegistrationID != attemptID {
		return fmt.Errorf("server activate response: registration_id %q is not the attempt %q this run activated", act.RegistrationID, attemptID)
	}
	return nil
}
