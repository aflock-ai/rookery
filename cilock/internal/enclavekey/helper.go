// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package enclavekey

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

// protocolVersion is the "v" every message carries. Either side refuses any
// other value, so a helper and a cilock that disagree fail at the first line.
const protocolVersion = 1

// fieldKeyData is the request member that names an Enclave key by its data.
const fieldKeyData = "key_data"

// requestTimeout bounds one answer. An Enclave signature takes milliseconds
// and no operation prompts the user, so a helper silent this long is hung.
var requestTimeout = 30 * time.Second

// maxLine bounds one response line; the largest legitimate answer is a few
// hundred bytes.
const maxLine = 64 << 10

// ErrNoHelper is a missing helper. It is not a failure of the key.
var ErrNoHelper = errors.New("enclavekey: the " + HelperName + " helper is not installed beside this cilock")

// ErrNoEnclave is a helper that runs but finds no Secure Enclave on this Mac.
var ErrNoEnclave = errors.New("enclavekey: this Mac has no usable Secure Enclave")

// helperPath is where the helper must be: the executable of the
// cilock-enclave.app bundle beside cilock's own resolved executable, nowhere
// else. A variable so tests point it at a fake.
var helperPath = func() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("enclavekey: locate cilock: %w", err)
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return "", fmt.Errorf("enclavekey: locate cilock: %w", err)
	}
	return filepath.Join(filepath.Dir(self), HelperName+".app", "Contents", "MacOS", HelperName), nil
}

// helperCommand builds the helper's process. The environment is empty so
// nothing from the caller's (DYLD_*, for one) reaches it. A variable so tests
// run a fake.
var helperCommand = func(path string) *exec.Cmd {
	c := exec.Command(path) // #nosec G204 -- path is helperPath, beside cilock, and verifyHelper checks it before use
	c.Env = []string{}
	return c
}

// verifyHelper is VerifyHelper (trust_darwin.go), a variable so tests run an
// unsigned fake. Nothing outside tests assigns it.
var verifyHelper = VerifyHelper

// Helper is a started, verified helper process. Its methods are safe for
// concurrent use; requests are serialized.
type Helper struct {
	mu   sync.Mutex
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  *bufio.Reader
	dead error
	// appAttest is whether the helper's probe advertised App Attest
	// (appattest.go). An older helper never says so, and is never asked.
	appAttest bool
}

// Start runs the helper, verifies its code signature while it waits on stdin
// and before it is sent anything, then asks it whether this Mac has an
// Enclave.
func Start() (*Helper, error) {
	path, err := helperPath()
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w (looked for %s)", ErrNoHelper, path)
		}
		return nil, fmt.Errorf("enclavekey: %w", err)
	}
	cmd := helperCommand(path)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("enclavekey: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("enclavekey: %w", err)
	}
	cmd.Stderr = nil
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("enclavekey: start %s: %w", path, err)
	}
	h := &Helper{cmd: cmd, in: in, out: bufio.NewReaderSize(stdout, 4096)}
	// The child is blocked reading its stdin, which this process holds open,
	// so the pid names this child for as long as the check takes.
	if err := verifyHelper(cmd.Process.Pid); err != nil {
		h.Close()
		return nil, fmt.Errorf("enclavekey: refusing %s: %w", path, err)
	}
	var probe struct {
		SecureEnclave bool `json:"secure_enclave"`
		AppAttest     bool `json:"app_attest"`
	}
	if err := h.call(map[string]any{"op": "probe"}, &probe); err != nil {
		h.Close()
		return nil, err
	}
	if !probe.SecureEnclave {
		h.Close()
		return nil, ErrNoEnclave
	}
	h.appAttest = probe.AppAttest
	return h, nil
}

// Close ends the helper: EOF on its stdin, then kill if it lingers.
func (h *Helper) Close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dead == nil {
		h.dead = errors.New("enclavekey: the helper is closed")
	}
	_ = h.in.Close()
	done := make(chan struct{})
	go func() { _ = h.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		_ = h.cmd.Process.Kill()
		<-done
	}
}

// Create makes a new key in the Enclave and returns its public half and the
// Enclave-wrapped key data that names it from now on.
func (h *Helper) Create() (*ecdsa.PublicKey, []byte, error) {
	var r struct {
		PublicKey []byte `json:"public_key"`
		KeyData   []byte `json:"key_data"`
	}
	if err := h.call(map[string]any{"op": "create"}, &r); err != nil {
		return nil, nil, err
	}
	if len(r.KeyData) == 0 {
		return nil, nil, errors.New("enclavekey: the helper created a key and returned no key data")
	}
	pub, err := parsePublic(r.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	return pub, r.KeyData, nil
}

// PublicKey asks the Enclave for the public half of keyData.
func (h *Helper) PublicKey(keyData []byte) (*ecdsa.PublicKey, error) {
	var r struct {
		PublicKey []byte `json:"public_key"`
	}
	if err := h.call(map[string]any{"op": "public-key", fieldKeyData: keyData}, &r); err != nil {
		return nil, err
	}
	return parsePublic(r.PublicKey)
}

// sign asks the Enclave to sign a SHA-256 digest with keyData, naming the
// public key recorded when it was made: the helper refuses key data that does
// not derive exactly that key. The caller verifies the answer; this returns
// whatever the helper said.
func (h *Helper) sign(keyData, publicKey, digest []byte) ([]byte, error) {
	var r struct {
		Signature []byte `json:"signature"`
	}
	if err := h.call(map[string]any{"op": "sign", fieldKeyData: keyData, "public_key": publicKey, "digest": digest}, &r); err != nil {
		return nil, err
	}
	return r.Signature, nil
}

// helperError is the helper's own refusal, with its code.
type helperError struct{ Code, Message string }

func (e *helperError) Error() string {
	return fmt.Sprintf("enclavekey: the helper refused (%s): %s", e.Code, e.Message)
}

// call sends one request and decodes one response into out. []byte fields
// travel as standard base64, encoding/json's form. Any failure to get a
// well-formed answer, its payload included, ends the helper: a helper that
// said one malformed thing is not trusted with the next request.
func (h *Helper) call(req map[string]any, out any) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dead != nil {
		return h.dead
	}
	req["v"] = protocolVersion
	line, err := json.Marshal(req)
	if err != nil {
		return fmt.Errorf("enclavekey: %w", err)
	}
	type result struct {
		line []byte
		err  error
	}
	got := make(chan result, 1)
	go func() {
		if _, err := h.in.Write(append(line, '\n')); err != nil {
			got <- result{err: err}
			return
		}
		l, err := readLine(h.out)
		got <- result{l, err}
	}()
	var r result
	select {
	case r = <-got:
	case <-time.After(requestTimeout):
		_ = h.cmd.Process.Kill()
		r = result{err: fmt.Errorf("no answer in %s", requestTimeout)}
	}
	if r.err != nil {
		h.dead = fmt.Errorf("enclavekey: the helper stopped answering %q: %w", req["op"], r.err)
		return h.dead
	}
	var head struct {
		V       int    `json:"v"`
		OK      bool   `json:"ok"`
		Code    string `json:"code"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(r.line, &head); err != nil {
		h.dead = fmt.Errorf("enclavekey: the helper answered %q with no JSON: %w", req["op"], err)
		return h.dead
	}
	if head.V != protocolVersion {
		h.dead = fmt.Errorf("enclavekey: the helper speaks protocol version %d; this cilock speaks %d", head.V, protocolVersion)
		return h.dead
	}
	if !head.OK {
		if head.Code == "no_enclave" {
			return ErrNoEnclave
		}
		return &helperError{Code: head.Code, Message: head.Message}
	}
	if err := json.Unmarshal(r.line, out); err != nil {
		h.dead = fmt.Errorf("enclavekey: decode the helper's %q answer: %w", req["op"], err)
		return h.dead
	}
	return nil
}

func readLine(r *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		buf = append(buf, chunk...)
		if len(buf) > maxLine {
			return nil, errors.New("answer longer than any the protocol defines")
		}
		if !isPrefix {
			return buf, nil
		}
	}
}

// parsePublic takes a SEC1 uncompressed P-256 point, the form CryptoKit's
// x963Representation answers, and refuses anything that is not on the curve.
func parsePublic(b []byte) (*ecdsa.PublicKey, error) {
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), b)
	if err != nil {
		return nil, fmt.Errorf("enclavekey: the helper's public key is not a P-256 point: %w", err)
	}
	return pub, nil
}

// Ready says whether a Secure Enclave key is reachable from this cilock now:
// macOS, a named signing team, and the helper installed beside cilock. It
// starts nothing; Start still verifies the helper it runs.
func Ready() error {
	if !Supported {
		return ErrUnsupported
	}
	if TeamID == "" {
		return ErrNoTeamID
	}
	path, err := helperPath()
	if err != nil {
		return err
	}
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("%w (looked for %s)", ErrNoHelper, path)
	}
	return nil
}
