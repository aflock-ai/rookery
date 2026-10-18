// Package nodeenroll enrolls an ALPS 2 node (plan alps2-linux-v5.md §4.1 steps
// 4 to 8) and keeps its TPM key blobs and registration in a private directory.
package nodeenroll

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Wire shapes from plan Appendix B (lane A1's nodeevidence types replace them).
// Binary fields are standard base64; credential blob and seed are TPM2B contents
// without the size prefix, publics TPMT_PUBLIC, the signature a TPMT_SIGNATURE.
const PathBegin, PathActivate = "/api/node/attest/begin", "/api/node/attest/activate"

type beginRequest struct {
	TenantID       string `json:"tenant_id"`
	EKPublicDERB64 string `json:"ek_public_der_b64"`
	AKPublicB64    string `json:"ak_public_b64"`
	KeyPublicB64   string `json:"key_public_b64"`
}

type beginResponse struct {
	AttemptID         string `json:"attempt_id"`
	CredentialBlobB64 string `json:"credential_blob_b64"`
	EncryptedSeedB64  string `json:"encrypted_seed_b64"`
	CertifyNonceB64   string `json:"certify_nonce_b64"`
}

type activateRequest struct {
	AttemptID        string `json:"attempt_id"`
	SecretB64        string `json:"secret_b64"`
	CertifyAttestB64 string `json:"certify_attest_b64"`
	CertifySigB64    string `json:"certify_sig_b64"`
}

type activateResponse struct {
	RegistrationGitoid string `json:"registration_gitoid"`
}

// State is what the node keeps between runs. Anyone who can read the blobs and
// open the TPM can sign as the node, so the directory must be owner-only.
type State struct {
	AK                 nodetpm.Blob `json:"ak"`
	Key                nodetpm.Blob `json:"key"`
	RegistrationGitoid string       `json:"registration_gitoid,omitempty"`
	TenantID           string       `json:"tenant_id,omitempty"`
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

// Client talks to judge-api over https, or http to a loopback address. It
// follows no redirect: one would replay the secret to a URL nothing checked.
type Client struct{ BaseURL string }

func (c *Client) post(ctx context.Context, path string, in, out any) error {
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return fmt.Errorf("platform url: %w", err)
	}
	if ip := net.ParseIP(u.Hostname()); u.Scheme != "https" &&
		(u.Scheme != "http" || (u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()))) {
		return fmt.Errorf("platform url %q: https required", c.BaseURL)
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.BaseURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	hc := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("POST %s: %w", path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("POST %s: read: %w", path, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("POST %s: %s: %s", path, resp.Status, strings.TrimSpace(string(data)))
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("POST %s: decode: %w", path, err)
	}
	return nil
}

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
// the tenant a human approved the EK in, goes on begin only (a lookup scope).
func Enroll(ctx context.Context, tpm transport.TPM, c *Client, dir, tenantID string) (*State, error) {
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
	ek, err := nodetpm.CreateEK(tpm)
	if err != nil {
		return nil, err
	}
	defer nodetpm.Flush(tpm, ek)
	ekKey, err := tpm2.Pub(ek.Public)
	if err != nil {
		return nil, err
	}
	ekDER, err := x509.MarshalPKIXPublicKey(ekKey)
	if err != nil {
		return nil, err
	}

	var begin beginResponse
	if err := c.post(ctx, PathBegin, beginRequest{
		TenantID: tenantID, EKPublicDERB64: b64(ekDER), AKPublicB64: b64(st.AK.Public), KeyPublicB64: b64(st.Key.Public),
	}, &begin); err != nil {
		return nil, err
	}
	blob, err1 := unb64("credential_blob_b64", begin.CredentialBlobB64)
	seed, err2 := unb64("encrypted_seed_b64", begin.EncryptedSeedB64)
	nonce, err3 := unb64("certify_nonce_b64", begin.CertifyNonceB64)
	if err := errors.Join(err1, err2, err3); err != nil {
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
	var act activateResponse
	if err := c.post(ctx, PathActivate, activateRequest{
		AttemptID: begin.AttemptID, SecretB64: b64(secret), CertifyAttestB64: b64(attest), CertifySigB64: b64(sig),
	}, &act); err != nil {
		return nil, err
	}
	if act.RegistrationGitoid == "" {
		return nil, errors.New("server activate response: empty registration_gitoid")
	}
	st.RegistrationGitoid, st.TenantID = act.RegistrationGitoid, tenantID
	return st, saveState(dir, st)
}
