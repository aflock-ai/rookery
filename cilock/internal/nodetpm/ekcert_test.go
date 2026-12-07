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

// jade:ring local

package nodetpm

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// A TPM with no EK certificate (swtpm unprovisioned, many fTPMs) is not an
// error: the request goes without one and the page says so.
func TestReadEKCertAbsentIsNil(t *testing.T) {
	cert, err := readEKCert(openTestTPM(t), specCertIndex[rsaEK])
	if err != nil || cert != nil {
		t.Fatalf("readEKCert on a TPM with no certificate = %x, %v; want nil, nil", cert, err)
	}
}

// A certificate longer than one NV read, padded the way some parts pad the
// index, comes back as exactly its DER bytes.
func TestReadEKCertReadsAPaddedCertificateInChunks(t *testing.T) {
	tpm := openTestTPM(t)
	der := selfSignedDER(t)
	if len(der) <= nvChunk {
		t.Fatalf("test certificate is %d bytes; it must span more than one %d-byte read", len(der), nvChunk)
	}
	provision(t, tpm, append(append([]byte{}, der...), make([]byte, 64)...))
	got, err := readEKCert(tpm, specCertIndex[rsaEK])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, der) {
		t.Fatalf("readEKCert returned %d bytes, want the %d-byte certificate", len(got), len(der))
	}
}

// The read size follows the TPM's own TPM_PT_NV_BUFFER_MAX (#15043): a part
// that reports less than nvChunk is read in its size, and the simulator
// reports a limit the default fits under.
func TestReadEKCertChunkFollowsTheNVBufferMax(t *testing.T) {
	for limit, want := range map[uint32]uint16{0: nvChunk, 512: 512, nvChunk: nvChunk, 2048: nvChunk} {
		if got := nvChunkFor(limit); got != want {
			t.Errorf("nvChunkFor(%d) = %d, want %d", limit, got, want)
		}
	}
	if got := nvBufferMax(openTestTPM(t)); got < nvChunk {
		t.Fatalf("the simulator reports TPM_PT_NV_BUFFER_MAX %d; want at least %d", got, nvChunk)
	}
}

// smallNVBufferTPM is a TPM that reports TPM_PT_NV_BUFFER_MAX as limit and
// refuses an NV_Read larger than it, as a part with a small buffer does.
type smallNVBufferTPM struct {
	transport.TPM
	limit uint16
	reads []uint16
}

func (s *smallNVBufferTPM) Send(cmd []byte) ([]byte, error) {
	if len(cmd) < 22 {
		return s.TPM.Send(cmd)
	}
	switch tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10])) {
	case tpm2.TPMCCNVRead: // ... size UINT16, offset UINT16
		size := binary.BigEndian.Uint16(cmd[len(cmd)-4:])
		s.reads = append(s.reads, size)
		if size > s.limit {
			return nil, fmt.Errorf("NV_Read of %d bytes is over this TPM's %d-byte buffer", size, s.limit)
		}
	case tpm2.TPMCCGetCapability: // capability UINT32, property UINT32, count UINT32
		if binary.BigEndian.Uint32(cmd[len(cmd)-12:]) == uint32(tpm2.TPMCapTPMProperties) &&
			binary.BigEndian.Uint32(cmd[len(cmd)-8:]) == uint32(tpm2.TPMPTNVBufferMax) {
			// TPM_ST_NO_SESSIONS, size 27, TPM_RC_SUCCESS; moreData NO,
			// TPM_CAP_TPM_PROPERTIES, one TPMS_TAGGED_PROPERTY.
			rsp := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTNoSessions))
			rsp = binary.BigEndian.AppendUint32(rsp, 27)
			rsp = binary.BigEndian.AppendUint32(rsp, 0)
			rsp = append(rsp, 0)
			rsp = binary.BigEndian.AppendUint32(rsp, uint32(tpm2.TPMCapTPMProperties))
			rsp = binary.BigEndian.AppendUint32(rsp, 1)
			rsp = binary.BigEndian.AppendUint32(rsp, uint32(tpm2.TPMPTNVBufferMax))
			return binary.BigEndian.AppendUint32(rsp, uint32(s.limit)), nil
		}
	}
	return s.TPM.Send(cmd)
}

// readEKCert itself reads in the TPM's own buffer size (#15373): through a
// TPM that reports 512 and refuses larger reads, a certificate spanning
// several chunks still reads whole, and no read asked for more than 512.
func TestReadEKCertReadsInTheTPMsBufferSize(t *testing.T) {
	sim := openTestTPM(t)
	der := selfSignedDER(t)
	provision(t, sim, append(append([]byte{}, der...), make([]byte, 64)...))
	small := &smallNVBufferTPM{TPM: sim, limit: 512}
	got, err := readEKCert(small, specCertIndex[rsaEK])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, der) {
		t.Fatalf("readEKCert returned %d bytes, want the %d-byte certificate", len(got), len(der))
	}
	if len(small.reads) < 2 {
		t.Fatalf("NV reads %v: the certificate should span more than one 512-byte read", small.reads)
	}
	for _, n := range small.reads {
		if n > small.limit {
			t.Fatalf("NV reads %v: one asked for more than the reported %d bytes", small.reads, small.limit)
		}
	}
}

// The owner may have set a password the node does not know; the index's own
// empty authorization still reads the certificate.
func TestReadEKCertNeedsNoOwnerPassword(t *testing.T) {
	simulatorOnly(t) // it sets an owner password it never clears
	tpm := openTestTPM(t)
	der := selfSignedDER(t)
	provision(t, tpm, der)
	if _, err := (tpm2.HierarchyChangeAuth{
		AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
		NewAuth:    tpm2.TPM2BAuth{Buffer: []byte("owner-secret")},
	}).Execute(tpm); err != nil {
		t.Fatalf("set an owner password: %v", err)
	}
	got, err := readEKCert(tpm, specCertIndex[rsaEK])
	if err != nil || !bytes.Equal(got, der) {
		t.Fatalf("readEKCert with an owner password = %d bytes, %v; want the certificate", len(got), err)
	}
}

func TestReadEKCertRefusesAnIndexThatIsNotDER(t *testing.T) {
	tpm := openTestTPM(t)
	provision(t, tpm, bytes.Repeat([]byte{0xff}, 32))
	if _, err := readEKCert(tpm, specCertIndex[rsaEK]); err == nil {
		t.Fatal("readEKCert accepted an index that holds no DER certificate")
	}
}

// The trimming runs without a TPM, so it is exercised where swtpm is absent.
func TestFirstDERTrimsPaddingAndRefusesNonDER(t *testing.T) {
	der := selfSignedDER(t)
	for _, pad := range [][]byte{nil, make([]byte, 64), bytes.Repeat([]byte{0xff}, 7)} {
		got, err := firstDER(append(append([]byte{}, der...), pad...))
		if err != nil || !bytes.Equal(got, der) {
			t.Fatalf("firstDER(cert + %d bytes of padding) = %d bytes, %v; want the %d-byte certificate", len(pad), len(got), err, len(der))
		}
	}
	for _, bad := range [][]byte{nil, {0xff, 0xff}, der[:len(der)/2], {0x02, 0x01, 0x01}} {
		if _, err := firstDER(bad); err == nil {
			t.Fatalf("firstDER(%x...) accepted bytes that do not start with a whole DER SEQUENCE", bad[:min(len(bad), 4)])
		}
	}
}

func selfSignedDER(t *testing.T) []byte {
	t.Helper()
	k := must(rsa.GenerateKey(rand.Reader, 2048))(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test EK", Organization: []string{"TestifySec"}},
		NotBefore: time.Unix(0, 0), NotAfter: time.Unix(1<<32, 0),
		DNSNames: []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"},
	}
	return must(x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k))(t)
}

// provision defines the profile's L-1 index as a manufacturer would and writes data.
func provision(t *testing.T, tpm transport.TPM, data []byte) {
	t.Helper()
	provisionAt(t, tpm, specCertIndex[rsaEK], data)
}

// provisionAt defines index as a manufacturer would and writes data.
func provisionAt(t *testing.T, tpm transport.TPM, index tpm2.TPMHandle, data []byte) {
	t.Helper()
	simulatorOnly(t)
	owner := tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)}
	def := tpm2.NVDefineSpace{AuthHandle: owner, PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
		NVIndex: index, NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{OwnerWrite: true, OwnerRead: true, AuthRead: true, NoDA: true, NT: tpm2.TPMNTOrdinary},
		DataSize:   uint16(len(data)), // #nosec G115 -- test data under 2 KiB
	})}
	if _, err := def.Execute(tpm); err != nil {
		t.Fatalf("define EK certificate index: %v", err)
	}
	pub := must(tpm2.NVReadPublic{NVIndex: index}.Execute(tpm))(t)
	for off := 0; off < len(data); off += nvChunk {
		end := min(off+nvChunk, len(data))
		_, err := tpm2.NVWrite{
			AuthHandle: owner, NVIndex: tpm2.NamedHandle{Handle: index, Name: pub.NVName},
			Data: tpm2.TPM2BMaxNVBuffer{Buffer: data[off:end]}, Offset: uint16(off), // #nosec G115 -- under 2 KiB
		}.Execute(tpm)
		if err != nil {
			t.Fatalf("write EK certificate index: %v", err)
		}
	}
}
