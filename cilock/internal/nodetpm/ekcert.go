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
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// EKCertIndex is where the TCG EK Credential Profile (2.5, §2.2.1.4) puts
// the certificate of the RSA-2048 EK that CreateEK makes for rsa-2048 (L-1).
const EKCertIndex tpm2.TPMHandle = 0x01C00002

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

// ReadEKCert returns the DER certificate the manufacturer provisioned for the
// RSA EK, or (nil, nil) when the TPM has none. It returns only the one DER
// element: some parts pad the index past the certificate.
func ReadEKCert(t transport.TPM) ([]byte, error) {
	t = retrying(t)
	pub, err := tpm2.NVReadPublic{NVIndex: EKCertIndex}.Execute(t)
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
	index := tpm2.NamedHandle{Handle: EKCertIndex, Name: pub.NVName}
	reader := tpm2.AuthHandle{Handle: EKCertIndex, Name: pub.NVName, Auth: tpm2.PasswordAuth(nil)}
	if !nv.Attributes.AuthRead {
		reader = tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)}
	}
	data := make([]byte, 0, nv.DataSize)
	chunk := nvChunkFor(nvBufferMax(t))
	for off := uint16(0); off < nv.DataSize; {
		n := min(nv.DataSize-off, chunk)
		rsp, err := tpm2.NVRead{
			AuthHandle: reader,
			NVIndex:    index,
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
