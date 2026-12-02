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
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/aflock-ai/rookery/cilock/internal/swtpmtest"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// swtpm starts a software TPM (swtpmtest.Binary decides skip or fail without one).
func swtpm(t *testing.T) transport.TPM {
	t.Helper()
	return swtpmtest.Open(t, swtpmtest.Binary(t))
}

// The node key's digest and attributes are what the TPM reports for the
// loaded object, and a blob from another TPM does not load.
func TestDeviceTPMReadsTheLoadedKeyBack(t *testing.T) {
	tpm := swtpm(t)
	d := DeviceTPM{T: tpm}
	_, ek, err := d.EKSHA256("")
	if err != nil || len(ek) != 64 {
		t.Fatalf("ek %q: %v", ek, err)
	}
	srk, err := nodetpm.CreateSRK(tpm)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := nodetpm.CreateKey(tpm, srk, nodetpm.SigningKeyTemplate())
	nodetpm.Flush(tpm, srk)
	if err != nil {
		t.Fatal(err)
	}
	k, err := d.ReadNodeKey(*blob)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"fixedTPM", "fixedParent", "sensitiveDataOrigin", "sign", "no-restricted"} {
		if !slices.Contains(k.Attributes, a) {
			t.Errorf("attributes %v lack %s", k.Attributes, a)
		}
	}
	var le *KeyLoadError
	if _, err := (DeviceTPM{T: swtpm(t)}).ReadNodeKey(*blob); !errors.As(err, &le) {
		t.Errorf("a key blob from another TPM: err %v, want a KeyLoadError", err)
	}
	// A Load that fails in transport says nothing about where the key was
	// made, so it must not read as load-failed (Codex on #14639).
	if _, err := (DeviceTPM{T: failLoad{tpm}}).ReadNodeKey(*blob); err == nil || errors.As(err, &le) {
		t.Errorf("a Load lost in transport: err %v, want an error that is not a KeyLoadError", err)
	}
}

// failLoad passes every command to the TPM except TPM2_Load, which fails the
// way a dropped connection does.
type failLoad struct{ transport.TPM }

func (f failLoad) Send(cmd []byte) ([]byte, error) {
	if len(cmd) >= 10 && binary.BigEndian.Uint32(cmd[6:10]) == uint32(tpm2.TPMCCLoad) {
		return nil, errors.New("transport: connection reset by peer")
	}
	return f.TPM.Send(cmd)
}

// Status reads the EK enroll presents: the enrolled type wins, --ek-type
// chooses on a node that has not enrolled, and a flag naming another type
// than the enrolled one is refused rather than printing an EK nobody
// approved (#24800).
func TestDeviceTPMReadsTheEKOfTheChosenType(t *testing.T) {
	tpm := swtpm(t)
	const rsa, p384 = nodeevidence.EKKeyRSA2048, nodeevidence.EKKeyECCNistP384
	sumOf := func(kt string) string {
		ek, err := nodetpm.CreateEK(tpm, kt)
		if err != nil {
			t.Fatal(err)
		}
		defer nodetpm.Flush(tpm, ek)
		sum, err := nodetpm.SPKISHA256(ek.Public)
		if err != nil {
			t.Fatal(err)
		}
		return sum
	}
	for _, c := range []struct{ flag, enrolled, want string }{
		{"", "", rsa}, {p384, "", p384}, {"", p384, p384}, {p384, p384, p384}, {"", rsa, rsa},
	} {
		kt, sum, err := DeviceTPM{T: tpm, EKType: c.flag}.EKSHA256(c.enrolled)
		if err != nil || kt != c.want || sum != sumOf(c.want) {
			t.Errorf("flag %q enrolled %q: %s %s %v; want the %s EK", c.flag, c.enrolled, kt, sum, err, c.want)
		}
	}
	if kt, _, err := (DeviceTPM{T: tpm, EKType: rsa}).EKSHA256(p384); err == nil {
		t.Errorf("--ek-type rsa-2048 on a node enrolled with ecc-nist-p384 read the %s EK", kt)
	}
}
