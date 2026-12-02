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

package nodetpm

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// ekCertIndexes is where the TCG EK Credential Profile 2.6 puts the
// certificate of the EK each default template makes: §2.2.2.4, the low range,
// "0x01c00002 RSA 2048 EK Certificate" (L-1) and "0x01c0000a ECC NIST P256 EK
// Certificate" (L-2); §2.2.2.5.1, the high range, "0x01c00016 ECC NIST P384
// EK Certificate (H-3)". The high-range RSA and P-256 indexes (H-1, H-2)
// certify other templates, so they are not read.
var ekCertIndexes = map[string]tpm2.TPMHandle{
	nodeevidence.EKKeyRSA2048:     0x01C00002,
	nodeevidence.EKKeyECCNistP256: 0x01C0000A,
	nodeevidence.EKKeyECCNistP384: 0x01C00016,
}

// ekPreference is the order SelectEK picks a template in when the TPM holds
// more than one certificate: the strongest first, so a node meets a verifier
// policy that requires an ECC EK whenever its TPM can.
var ekPreference = []string{nodeevidence.EKKeyECCNistP384, nodeevidence.EKKeyECCNistP256, nodeevidence.EKKeyRSA2048}

// ErrNoEKCert: the EK asked for is one the TPM holds no certificate for,
// although it holds one for another template.
var ErrNoEKCert = errors.New("this TPM holds no certificate for that EK")

// SelectedEK is the EK a node presents: its key type, the loaded EK (the
// caller flushes it) and the manufacturer's certificate for it, nil when the
// TPM holds none.
type SelectedEK struct {
	KeyType string
	EK      *Object
	CertDER []byte
}

// SelectEK chooses the EK for a node that has not enrolled, from the
// certificates the TPM holds, and creates it. want, when set, must be one of
// the three key types; on a TPM that holds any EK certificate, at any of the
// profile's certificate indexes, it must be one the TPM holds a certificate
// for (ErrNoEKCert). Left empty, it is the first template in ekPreference the
// TPM holds a certificate for, else rsa-2048, the EK nodes always used. A TPM
// with no EK certificate at all (NitroTPM, an unprovisioned fTPM) may be
// asked for any template: its EK is trusted from outside the TPM. A
// certificate whose key is not the EK the template makes is refused, never
// sent: the profile (§2.2.2.8 step 5b) says only a match "corresponds to the
// certificate".
func SelectEK(t transport.TPM, want string) (*SelectedEK, error) {
	if _, ok := ekCertIndexes[want]; want != "" && !ok {
		return nil, fmt.Errorf("EK type %q: %w", want, ErrNotEK)
	}
	t = retrying(t)
	certs, err := ekCertHandles(t)
	if err != nil {
		return nil, err
	}
	kt, err := chooseEK(certs, want)
	if err != nil {
		return nil, err
	}
	return createSelected(t, kt, certs)
}

// EnrolledEK recreates the EK of keyType for a node that enrolled with it.
// That EK was approved, so it needs no certificate; one the TPM holds is
// still sent, and refused when its key is not the EK.
func EnrolledEK(t transport.TPM, keyType string) (*SelectedEK, error) {
	if _, ok := ekCertIndexes[keyType]; !ok {
		return nil, fmt.Errorf("EK type %q: %w", keyType, ErrNotEK)
	}
	t = retrying(t)
	certs, err := ekCertHandles(t)
	if err != nil {
		return nil, err
	}
	return createSelected(t, keyType, certs)
}

// createSelected creates the EK of kt and reads, and matches, its
// certificate when certs holds one.
func createSelected(t transport.TPM, kt string, certs map[tpm2.TPMHandle]bool) (*SelectedEK, error) {
	var cert []byte
	if index := ekCertIndexes[kt]; certs[index] {
		var err error
		if cert, err = readEKCert(t, index); err != nil || cert == nil {
			return nil, errors.Join(fmt.Errorf("read the %s EK certificate", kt), err)
		}
	}
	ek, err := CreateEK(t, kt)
	if err != nil {
		return nil, err
	}
	if cert != nil {
		if err := certIsEK(cert, ek); err != nil {
			Flush(t, ek)
			return nil, fmt.Errorf("the %s EK certificate at %#x: %w", kt, ekCertIndexes[kt], err)
		}
	}
	return &SelectedEK{KeyType: kt, EK: ek, CertDER: cert}, nil
}

// chooseEK is SelectEK's key type, given every EK certificate index the TPM
// defines.
func chooseEK(certs map[tpm2.TPMHandle]bool, want string) (string, error) {
	var held []string
	for _, kt := range ekPreference {
		if certs[ekCertIndexes[kt]] {
			held = append(held, kt)
		}
	}
	switch {
	case want == "" && len(held) > 0:
		return held[0], nil
	case want == "":
		return nodeevidence.EKKeyRSA2048, nil
	case slices.Contains(held, want), len(certs) == 0:
		return want, nil
	}
	return "", fmt.Errorf("%w: it holds EK certificates only for %s, none for %s", ErrNoEKCert, heldNames(held, certs), want)
}

func heldNames(held []string, certs map[tpm2.TPMHandle]bool) string {
	if len(held) > 0 {
		return strings.Join(held, ", ")
	}
	var hs []string
	for h := range certs {
		hs = append(hs, fmt.Sprintf("%#x", uint32(h)))
	}
	slices.Sort(hs)
	return "templates this node does not use (" + strings.Join(hs, ", ") + ")"
}

// The profile's EK certificate range (§2.2.2.8 step 1): 0x01C00000 to
// 0x01C07FFF, less the EK certificate chain range 0x01C00100 to 0x01C001FF.
// A certificate sits at 0x01c00002 or 0x01c0000a in the low range
// (§2.2.2.4) and at an even index from 0x01c00012 in the high range
// (§2.2.2.5).
const (
	ekRangeFirst, ekRangeEnd = tpm2.TPMHandle(0x01C00000), tpm2.TPMHandle(0x01C08000)
	ekChainFirst, ekChainEnd = tpm2.TPMHandle(0x01C00100), tpm2.TPMHandle(0x01C00200)
	ekHighFirst              = tpm2.TPMHandle(0x01C00012)
)

func isEKCertHandle(h tpm2.TPMHandle) bool {
	switch {
	case h == 0x01C00002 || h == 0x01C0000A:
		return true
	case h < ekHighFirst || h >= ekRangeEnd || h%2 != 0:
		return false
	}
	return h < ekChainFirst || h >= ekChainEnd
}

// ekCertHandles is every EK certificate index the TPM defines.
func ekCertHandles(t transport.TPM) (map[tpm2.TPMHandle]bool, error) {
	out := map[tpm2.TPMHandle]bool{}
	for next := ekRangeFirst; ; {
		rsp, err := tpm2.GetCapability{Capability: tpm2.TPMCapHandles, Property: uint32(next), PropertyCount: 64}.Execute(t)
		if err != nil {
			return nil, fmt.Errorf("list the TPM's EK certificate indexes: %w", err)
		}
		hs, err := rsp.CapabilityData.Data.Handles()
		if err != nil {
			return nil, fmt.Errorf("list the TPM's EK certificate indexes: %w", err)
		}
		for _, h := range hs.Handle {
			if h >= ekRangeEnd {
				return out, nil
			}
			if isEKCertHandle(h) {
				out[h] = true
			}
			next = h + 1
		}
		if !rsp.MoreData || len(hs.Handle) == 0 {
			return out, nil
		}
	}
}

// certIsEK checks that cert certifies ek's public key.
func certIsEK(cert []byte, ek *Object) error {
	c, err := x509.ParseCertificate(cert)
	if err != nil {
		return fmt.Errorf("not an X.509 certificate: %w", err)
	}
	pub, err := tpm2.Pub(ek.Public)
	if err != nil {
		return err
	}
	k, ok := c.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !k.Equal(pub) {
		return errors.New("its key is not this TPM's EK")
	}
	return nil
}

// nvChunk is the read size when the TPM does not report its
// MAX_NV_BUFFER_SIZE (1024 on most parts); one that reports less is read in
// chunks of what it reports (#15043).
const nvChunk = 768

// nvChunkFor is the NV read size for a TPM reporting TPM_PT_NV_BUFFER_MAX of
// limit, 0 when it could not be read.
func nvChunkFor(limit uint32) uint16 {
	if limit == 0 || limit >= nvChunk {
		return nvChunk
	}
	return uint16(limit) // #nosec G115 -- limit < nvChunk
}

// nvBufferMax is the TPM's TPM_PT_NV_BUFFER_MAX, or 0 when it does not say.
func nvBufferMax(t transport.TPM) uint32 {
	rsp, err := tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTNVBufferMax),
		PropertyCount: 1,
	}.Execute(t)
	if err != nil {
		return 0
	}
	props, err := rsp.CapabilityData.Data.TPMProperties()
	if err != nil || len(props.TPMProperty) == 0 || props.TPMProperty[0].Property != tpm2.TPMPTNVBufferMax {
		return 0
	}
	return props.TPMProperty[0].Value
}

// readEKCert returns the DER certificate the manufacturer provisioned at
// index, or (nil, nil) when the TPM has none. It returns only the one DER
// element: some parts pad the index past the certificate.
func readEKCert(t transport.TPM, index tpm2.TPMHandle) ([]byte, error) {
	t = retrying(t)
	pub, err := tpm2.NVReadPublic{NVIndex: index}.Execute(t)
	if errors.Is(err, tpm2.TPMRCHandle) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read EK certificate index: %w", err)
	}
	nv, err := pub.NVPublic.Contents()
	if err != nil {
		return nil, fmt.Errorf("decode EK certificate index: %w", err)
	}
	// Read with the index's own (empty) authorization when it allows that, as
	// the profile provisions it: the owner hierarchy may carry a password the
	// node does not know. Only an index without AUTHREAD falls back to the
	// owner's empty authorization.
	nvIndex := tpm2.NamedHandle{Handle: index, Name: pub.NVName}
	reader := tpm2.AuthHandle{Handle: index, Name: pub.NVName, Auth: tpm2.PasswordAuth(nil)}
	if !nv.Attributes.AuthRead {
		reader = tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)}
	}
	data := make([]byte, 0, nv.DataSize)
	chunk := nvChunkFor(nvBufferMax(t))
	for off := uint16(0); off < nv.DataSize; {
		n := min(nv.DataSize-off, chunk)
		rsp, err := tpm2.NVRead{
			AuthHandle: reader,
			NVIndex:    nvIndex,
			Size:       n, Offset: off,
		}.Execute(t)
		if err != nil {
			return nil, fmt.Errorf("read EK certificate: %w", err)
		}
		data = append(data, rsp.Data.Buffer...)
		off += n
	}
	return firstDER(data)
}

// firstDER is the one DER SEQUENCE data starts with, without what follows it.
func firstDER(data []byte) ([]byte, error) {
	var cert cryptobyte.String
	in := cryptobyte.String(data)
	if !in.ReadASN1Element(&cert, asn1.SEQUENCE) {
		return nil, errors.New("the EK certificate index does not hold a DER certificate")
	}
	return cert, nil
}
