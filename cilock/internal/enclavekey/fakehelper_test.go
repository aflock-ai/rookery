// jade:ring local

package enclavekey

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// fakeHelperEnv turns this test binary into a fake cilock-enclave helper that
// speaks the §3.2 protocol with a software P-256 key, so every test runs on
// every OS and CI needs no Mac. Its value picks a misbehaviour.
const fakeHelperEnv = "ENCLAVEKEY_FAKE_HELPER"

// useFakeHelper points Start at this test binary in fake mode and skips the
// code-signature check, which trust_darwin_test.go covers on its own.
func useFakeHelper(t *testing.T, mode string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	path, command, verify := helperPath, helperCommand, verifyHelper
	t.Cleanup(func() { helperPath, helperCommand, verifyHelper = path, command, verify })
	helperPath = func() (string, error) { return exe, nil }
	helperCommand = func(p string) *exec.Cmd {
		c := exec.Command(p)
		c.Env = append(os.Environ(), fakeHelperEnv+"="+mode)
		return c
	}
	verifyHelper = func(int) error { return nil }
}

type fakeRequest struct {
	V         int    `json:"v"`
	Op        string `json:"op"`
	KeyData   []byte `json:"key_data"`
	Digest    []byte `json:"digest"`
	PublicKey []byte `json:"public_key"`
	Challenge []byte `json:"challenge"`
}

// runFakeHelper answers one line per request until EOF. key_data is the raw
// private scalar: a fake has no Enclave to wrap it.
func runFakeHelper(mode string, in io.Reader, out io.Writer) int {
	enc := json.NewEncoder(out)
	reply := func(m map[string]any) {
		if _, ok := m["v"]; !ok {
			m["v"] = 1
		}
		_ = enc.Encode(m)
	}
	refuse := func(code, msg string) { reply(map[string]any{"ok": false, "code": code, "message": msg}) }
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		var req fakeRequest
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil || req.V != 1 {
			refuse("bad_request", fmt.Sprint(err))
			continue
		}
		if mode == "v2" {
			reply(map[string]any{"v": 2, "ok": true, "secure_enclave": true})
			continue
		}
		switch req.Op {
		case "probe":
			reply(map[string]any{"ok": true, "helper_version": "fake", "secure_enclave": mode != "no-enclave",
				"app_attest": strings.HasPrefix(mode, "app-attest")})
		case "create":
			if mode == "garbage" {
				_, _ = io.WriteString(out, "not json\n")
				continue
			}
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			d, _ := k.Bytes()
			pub, _ := k.PublicKey.Bytes()
			if mode == "bad-point" {
				pub = make([]byte, 65)
				pub[0] = 4
			}
			reply(map[string]any{"ok": true, "public_key": pub, "key_data": d})
		case "public-key":
			k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), req.KeyData)
			if err != nil {
				refuse("key_invalid", err.Error())
				continue
			}
			if mode == "bad-base64" {
				reply(map[string]any{"ok": true, "public_key": "not base64!"})
				continue
			}
			pub, _ := k.PublicKey.Bytes()
			reply(map[string]any{"ok": true, "public_key": pub})
		case "sign":
			switch mode {
			case "exit-on-sign":
				return 3
			case "hang":
				// A timer, not select{}: with every goroutine blocked the
				// runtime would kill the process as deadlocked, and the
				// test would see an exit instead of a timeout.
				time.Sleep(time.Hour)
			}
			k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), req.KeyData)
			if err != nil {
				refuse("key_invalid", err.Error())
				continue
			}
			// As the real helper does: sign only with the recorded key.
			if pub, _ := k.PublicKey.Bytes(); !bytes.Equal(pub, req.PublicKey) {
				refuse("key_invalid", "key_data does not name the recorded public key")
				continue
			}
			if mode == "wrong-key" {
				k, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			}
			sig, _ := ecdsa.SignASN1(rand.Reader, k, req.Digest)
			reply(map[string]any{"ok": true, "signature": sig})
		case "app-attest-attest":
			// The answer echoes what it was asked about, so a test can see
			// the key data and the challenge arrived intact.
			id := sha256.Sum256(append(append([]byte{}, req.KeyData...), req.Challenge...))
			switch mode {
			case "app-attest-unsupported":
				refuse("no_app_attest", "App Attest is not available to this helper")
			case "app-attest-short-id":
				reply(map[string]any{"ok": true, "key_id": id[:5], "attestation": []byte("att")})
			case "app-attest-empty":
				reply(map[string]any{"ok": true, "key_id": id[:], "attestation": []byte{}})
			default:
				reply(map[string]any{"ok": true, "key_id": id[:], "attestation": append([]byte("att:"), req.Challenge...)})
			}
		default:
			refuse("bad_request", "unknown op "+req.Op)
		}
	}
	if err := sc.Err(); err != nil {
		fmt.Fprintln(os.Stderr, "fake helper: reading requests:", err)
		return 1
	}
	return 0
}
