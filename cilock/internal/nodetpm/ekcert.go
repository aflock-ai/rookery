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
// the certificate of the RSA-2048 EK that CreateEK makes.
const EKCertIndex tpm2.TPMHandle = 0x01C00002

// nvChunk stays under every TPM's MAX_NV_BUFFER_SIZE (1024 on most parts).
const nvChunk = 768

// ReadEKCert returns the DER certificate the manufacturer provisioned for the
// RSA EK, or (nil, nil) when the TPM has none. It returns only the one DER
// element: some parts pad the index past the certificate.
func ReadEKCert(t transport.TPM) ([]byte, error) {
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
	for off := uint16(0); off < nv.DataSize; {
		n := min(nv.DataSize-off, nvChunk)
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
