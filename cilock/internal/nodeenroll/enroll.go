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
	"net/http"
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
	// KeyAlgorithm is the nodeevidence key.algorithm of the AK and key
	// (ecdsa-p384 where the TPM has P-384 and the platform admits it, else
	// ecdsa-p256). It is the node's own record; the blobs' public areas are
	// what decide, and a state kept before it was recorded holds P-256 keys.
	KeyAlgorithm string `json:"key_algorithm,omitempty"`
	// ActivationSent is saved before activate is sent: from then on the
	// platform may hold a registration naming these keys even when the
	// answer was lost, so they are never replaced (refusesP384).
	ActivationSent bool `json:"activation_sent,omitempty"`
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

// errEmptyStateDir: an empty state directory (--state-dir=) would resolve to
// the working directory, so it is refused before anything resolves it.
var errEmptyStateDir = errors.New("nodeenroll: the state directory is empty; name one with --state-dir")

// stateDirPath is dir made absolute and clean, the one path every later
// check, read and write uses. An empty dir is refused, not resolved.
func stateDirPath(dir string) (string, error) {
	if dir == "" {
		return "", errEmptyStateDir
	}
	return filepath.Abs(dir)
}

// makeStateDir resolves dir once (stateDirPath) and makes it private
// (mkdirPrivate): the path it returns is the one Enroll loads and saves under.
func makeStateDir(dir string) (string, error) {
	dir, err := stateDirPath(dir)
	if err != nil {
		return "", err
	}
	return dir, mkdirPrivate(dir)
}

// LoadState reads dir/node.json: (nil, nil) only when it does not exist, an
// error when dir or the file is a symlink or reachable by group or other, or,
// on Windows, when an ancestor of dir fails the check mkdirPrivate applies
// before it creates state (checkStateAncestors): every read of node state
// (enroll, status, vouch-agent, serve, the device key) comes through here.
func LoadState(dir string) (*State, error) {
	dir, err := stateDirPath(dir)
	if err != nil {
		return nil, err
	}
	// The ancestors first, so nothing is looked up through a redirected one.
	// A missing ancestor is os.ErrNotExist, the same "no state" a missing dir is.
	if err = checkStateAncestors(dir); err != nil {
		return nil, err
	}
	if err = checkPrivate(dir); err != nil {
		return nil, err
	}
	p := filepath.Join(dir, stateFile)
	if err = checkPrivate(p); errors.Is(err, os.ErrNotExist) {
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
	if st.KeyAlgorithm == "" {
		// A state kept before key_algorithm was recorded: its blobs say.
		if pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](st.Key.Public); err == nil {
			st.KeyAlgorithm, _ = nodetpm.KeyAlgorithm(*pub)
		}
	}
	return &st, nil
}

// checkPrivate: p is private to the account running the node: no group or
// other bit on Unix (private_unix.go), the owner's own DACL on Windows
// (private_windows.go, judged by checkPrivateSecurity).
func checkPrivate(p string) error { return checkPrivatePath(p) }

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
		alg, aerr := nodetpm.PreferredKeyAlgorithm(tpm)
		if aerr != nil {
			return nil, nil, nil, aerr
		}
		st = &State{}
		if err = makeKeys(tpm, srk, st, alg); err != nil {
			return nil, nil, nil, err
		}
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

// decodeBegin reads begin's answer: the credential blob, the encrypted seed
// and the certify nonce, each non-empty base64, an attempt id, and a nonce of
// at most 64 bytes.
func decodeBegin(begin *nodeevidence.AttestBeginResponse) (blob, seed, nonce []byte, err error) {
	blob, err1 := unb64("credential_blob_b64", begin.CredentialBlobB64)
	seed, err2 := unb64("encrypted_seed_b64", begin.EncryptedSeedB64)
	nonce, err3 := unb64("certify_nonce_b64", begin.CertifyNonceB64)
	if err = errors.Join(err1, err2, err3); err != nil {
		return nil, nil, nil, err
	}
	if begin.AttemptID == "" || len(nonce) > 64 {
		return nil, nil, nil, errors.New("server begin response: missing attempt_id or nonce over 64 bytes")
	}
	return blob, seed, nonce, nil
}

// ekDERof is the EK's DER SubjectPublicKeyInfo, what begin sends.
func ekDERof(ek *nodetpm.Object) ([]byte, error) {
	k, err := tpm2.Pub(ek.Public)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKIXPublicKey(k)
}

// makeKeys creates the AK and key for alg into st. A TPM that lists P-384
// but cannot make the P-384/SHA-384 template (a TPM without SHA-384) gets the
// P-256 pair: the TPM's own answer decides, not only its curve list.
func makeKeys(tpm transport.TPM, srk *nodetpm.Object, st *State, alg string) error {
	create := func(alg string) (*nodetpm.Blob, *nodetpm.Blob, error) {
		akT, err1 := nodetpm.AKTemplateFor(alg)
		keyT, err2 := nodetpm.SigningKeyTemplateFor(alg)
		if err := errors.Join(err1, err2); err != nil {
			return nil, nil, err
		}
		akb, err := nodetpm.CreateKey(tpm, srk, akT)
		if err != nil {
			return nil, nil, err
		}
		keyb, err := nodetpm.CreateKey(tpm, srk, keyT)
		return akb, keyb, err
	}
	akb, keyb, err := create(alg)
	if err != nil && alg != nodeevidence.NodeKeyECDSAP256 && unsupportedTemplate(err) {
		alg = nodeevidence.NodeKeyECDSAP256
		akb, keyb, err = create(alg)
	}
	if err != nil {
		return err
	}
	st.AK, st.Key, st.KeyAlgorithm = *akb, *keyb, alg
	return nil
}

// markActivationSent saves ActivationSent before activate goes out: from then
// on the platform may register these keys even if its answer is lost, so no
// later refusal may replace them (refusesP384).
func markActivationSent(dir string, st *State) error {
	if st.ActivationSent {
		return nil
	}
	st.ActivationSent = true
	return saveState(dir, st)
}

// unsupportedTemplate is a TPM answer that it cannot make this template at
// all (an unsupported curve, hash, scheme, KDF or parameter value), as
// against a transient failure, which is returned so enrollment can retry.
func unsupportedTemplate(err error) bool {
	for _, rc := range []tpm2.TPMRC{tpm2.TPMRCCurve, tpm2.TPMRCHash, tpm2.TPMRCScheme, tpm2.TPMRCKDF, tpm2.TPMRCValue, tpm2.TPMRCAsymmetric} {
		if errors.Is(err, rc) {
			return true
		}
	}
	return false
}

// refusesP384 is a begin refusal that means "this platform does not take a
// P-384 AK or key": key_algorithm_not_admitted from a platform with P-384 off,
// or invalid_key from one built before P-384 existed, for a node whose keys
// are P-384 and for which no activate was ever sent. Once one was, the
// platform may hold a registration naming these keys even if the answer was
// lost, and they are never replaced.
func refusesP384(err error, st *State) bool {
	var se *attestclient.StatusError
	return errors.As(err, &se) && se.StatusCode == http.StatusBadRequest &&
		(se.Code == "key_algorithm_not_admitted" || se.Code == "invalid_key") &&
		st.RegistrationGitoid == "" && !st.ActivationSent && st.KeyAlgorithm == nodeevidence.NodeKeyECDSAP384
}

// fallBackToP256 replaces a never-enrolled node's P-384 keys with P-256 ones
// and saves them. The caller has flushed every loaded object (swtpm has three
// object slots) and enrolls again, which then loads the P-256 pair.
func fallBackToP256(tpm transport.TPM, dir string, st *State) error {
	srk, err := nodetpm.CreateSRK(tpm)
	if err != nil {
		return err
	}
	defer nodetpm.Flush(tpm, srk)
	if err = makeKeys(tpm, srk, st, nodeevidence.NodeKeyECDSAP256); err != nil {
		return err
	}
	return saveState(dir, st)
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
	dir, err := makeStateDir(dir)
	if err != nil {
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
	ekDER, err := ekDERof(ek)
	if err != nil {
		return nil, err
	}

	wire := &attestclient.Client{BaseURL: c.BaseURL, TenantID: tenantID}
	begin, err := wire.Begin(ctx, nodeevidence.AttestBeginRequest{
		EKPublicDERB64: b64(ekDER), AKPublicB64: b64(st.AK.Public), KeyPublicB64: b64(st.Key.Public),
	})
	if refusesP384(err, st) {
		// The platform does not take P-384 yet (node-key-p384.md): make the
		// P-256 pair, which every platform takes, and enroll with it. The
		// retry cannot come back here: the new state's keys are P-256.
		nodetpm.Flush(tpm, ek)
		nodetpm.Flush(tpm, ak)
		nodetpm.Flush(tpm, key)
		if ferr := fallBackToP256(tpm, dir, st); ferr != nil {
			return nil, ferr
		}
		return Enroll(ctx, tpm, c, dir, tenantID, ekType)
	}
	if err != nil {
		return nil, err
	}
	blob, seed, nonce, err := decodeBegin(begin)
	if err != nil {
		return nil, err
	}
	secret, err := nodetpm.ActivateCredential(tpm, ak, ek, blob, seed)
	if err != nil {
		return nil, err
	}
	attest, sig, err := nodetpm.Certify(tpm, key, ak, nonce)
	if err != nil {
		return nil, err
	}
	if err = markActivationSent(dir, st); err != nil {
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
