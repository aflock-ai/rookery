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

package nodestatus

import (
	"crypto"
	"errors"

	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
	"github.com/aflock-ai/rookery/cilock/internal/nodesign"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// DeviceTPM reads a real TPM. EKType is the operator's --ek-type, "" to let
// the node's enrolled type or the TPM's certificates choose.
type DeviceTPM struct {
	T      transport.TPM
	EKType string
}

// EKSHA256 creates the EK enroll would present (nodeenroll.SelectEK) and
// hashes its SPKI.
func (d DeviceTPM) EKSHA256(enrolled string) (string, string, error) {
	sel, err := nodeenroll.SelectEK(d.T, d.EKType, &nodeenroll.State{EKKeyType: enrolled})
	if err != nil {
		return "", "", err
	}
	defer nodetpm.Flush(d.T, sel.EK)
	sum, err := nodetpm.SPKISHA256(sel.EK.Public)
	return sel.KeyType, sum, err
}

// NodeSigner loads b under a fresh SRK; the key signs inside the TPM and
// close flushes both.
func (d DeviceTPM) NodeSigner(b nodetpm.Blob) (crypto.Signer, func(), error) {
	srk, err := nodetpm.CreateSRK(d.T)
	if err != nil {
		return nil, nil, err
	}
	key, err := nodetpm.Load(d.T, srk, &b)
	if err != nil {
		nodetpm.Flush(d.T, srk)
		return nil, nil, err
	}
	release := func() { nodetpm.Flush(d.T, key); nodetpm.Flush(d.T, srk) }
	cs, err := nodesign.NewCryptoSigner(d.T, key)
	if err != nil {
		release()
		return nil, nil, err
	}
	return cs, release, nil
}

// ReadNodeKey loads b under a fresh SRK and asks the TPM for the loaded
// object's public area, so the digest and attributes are the TPM's answer.
func (d DeviceTPM) ReadNodeKey(b nodetpm.Blob) (NodeKey, error) {
	srk, err := nodetpm.CreateSRK(d.T)
	if err != nil {
		return NodeKey{}, err
	}
	defer nodetpm.Flush(d.T, srk)
	key, err := nodetpm.Load(d.T, srk, &b)
	if err != nil {
		// Only the TPM's own refusal of the blob is load-failed. A transport
		// error, a decode error or a TPM warning (retry, out of memory) says
		// nothing about where the key was made, so it stays unknown.
		var rc tpm2.TPMRC
		if errors.As(err, &rc) && !rc.IsWarning() {
			return NodeKey{}, &KeyLoadError{Err: err}
		}
		return NodeKey{}, err
	}
	defer nodetpm.Flush(d.T, key)
	rsp, err := tpm2.ReadPublic{ObjectHandle: key.Handle}.Execute(nodetpm.Retrying(d.T))
	if err != nil {
		return NodeKey{}, err
	}
	pub, err := rsp.OutPublic.Contents()
	if err != nil {
		return NodeKey{}, err
	}
	sum, err := nodetpm.SPKISHA256(*pub)
	if err != nil {
		return NodeKey{}, err
	}
	return NodeKey{SHA256: sum, Attributes: attributes(pub.ObjectAttributes)}, nil
}

// attributes names the attributes a verifier's B3 reads, set or clear.
func attributes(a tpm2.TPMAObject) []string {
	var out []string
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"fixedTPM", a.FixedTPM}, {"fixedParent", a.FixedParent}, {"sensitiveDataOrigin", a.SensitiveDataOrigin},
		{"sign", a.SignEncrypt}, {"restricted", a.Restricted},
	} {
		if f.set {
			out = append(out, f.name)
		} else {
			out = append(out, "no-"+f.name)
		}
	}
	return out
}
