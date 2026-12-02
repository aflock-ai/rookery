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
	"io/fs"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
)

// TPM is what status reads from the TPM: the endorsement key's SPKI digest,
// and the node key's public area as the TPM reports it after loading the blob
// (never as the blob says it is).
type TPM interface {
	// EKSHA256 creates the EK of the type the node enrolled with (enrolled,
	// "" when it has not) and names its type and SPKI digest.
	EKSHA256(enrolled string) (keyType, sum string, err error)
	ReadNodeKey(b nodetpm.Blob) (NodeKey, error)
	// NodeSigner loads b and signs with it inside the TPM; close flushes it.
	NodeSigner(b nodetpm.Blob) (signer crypto.Signer, close func(), err error)
}

// NodeKey is the loaded node key: its SPKI digest and the attributes set on
// it, by TPM name.
type NodeKey struct {
	SHA256     string
	Attributes []string
}

// More states, used only by the TPM facts.
const (
	StatePresent    = "present"
	StateRead       = "read"
	StateLoaded     = "loaded"
	StateLoadFailed = "load-failed"
	StateRecorded   = "recorded"
	StateIncomplete = "incomplete"
)

// KeyEKType is the EK fact's key type item (a nodeevidence ek.key_type).
const KeyEKType = "key_type"

var errNoTPM = errors.New("the TPM could not be opened, so it was not asked")

// KeyLoadError is the TPM refusing to load the node key blob: a TPM error
// response that is not a warning. Only this error makes the node key
// load-failed; any other ReadNodeKey error (the SRK, a transport failure, a
// blob that does not decode, a TPM warning, or reading the loaded key's
// public area) leaves it unknown.
type KeyLoadError struct{ Err error }

func (e *KeyLoadError) Error() string { return e.Err.Error() }
func (e *KeyLoadError) Unwrap() error { return e.Err }

// TPMFacts reads the TPM, its endorsement key, the node key and the
// registration enroll recorded. tpm is nil when opening device failed with
// openErr. Each fact stands alone: one failed read makes that fact unknown
// and the others are still read.
func TPMFacts(device string, tpm TPM, openErr error, stateDir string) []Fact {
	return TPMFactsAsking(device, tpm, openErr, stateDir, nil)
}

// TPMFactsAsking is TPMFacts plus, when ask is set, the platform fact asked
// from the same node.json snapshot and node key fact.
func TPMFactsAsking(device string, tpm TPM, openErr error, stateDir string, ask func(*nodeenroll.State, Fact) Fact) []Fact {
	dev := []Item{{"device", device}}
	var facts []Fact
	switch {
	case openErr == nil:
		facts = append(facts, describe(IDTPM, StatePresent, dev))
	case errors.Is(openErr, fs.ErrNotExist):
		facts = append(facts, describe(IDTPM, StateAbsent, dev))
	default:
		facts = append(facts, unknown(IDTPM, openErr, dev...))
	}
	stateFile := []Item{{"state", stateDir + "/node.json"}}
	st, err := nodeenroll.LoadState(stateDir)
	// The EK is the one the node enrolled with. An unreadable node.json
	// leaves it unknown: the TPM's choice could be another EK than the one
	// approved, and an approver would compare the wrong fingerprint.
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		facts = append(facts, unknown(IDEK, err, stateFile...))
	} else {
		facts = append(facts, ekFact(tpm, st.EKType()))
	}
	switch {
	case errors.Is(err, fs.ErrNotExist) || (err == nil && st == nil):
		facts = append(facts, describe(IDNodeKey, StateAbsent, stateFile), describe(IDRegistration, StateAbsent, stateFile))
		st = nil
	case err != nil:
		facts = append(facts, unknown(IDNodeKey, err, stateFile...), unknown(IDRegistration, err, stateFile...))
		st = nil
	default:
		facts = append(facts, nodeKeyFact(tpm, st, stateFile), registrationFact(st, stateFile))
	}
	if ask != nil {
		facts = append(facts, ask(st, facts[len(facts)-2]))
	}
	return facts
}

func ekFact(tpm TPM, enrolled string) Fact {
	if tpm == nil {
		return unknown(IDEK, errNoTPM)
	}
	kt, sum, err := tpm.EKSHA256(enrolled)
	if err != nil {
		return unknown(IDEK, err)
	}
	return describe(IDEK, StateRead, []Item{{keySHA256, sum}, {KeyEKType, kt}})
}

func nodeKeyFact(tpm TPM, st *nodeenroll.State, ev []Item) Fact {
	if tpm == nil {
		return unknown(IDNodeKey, errNoTPM, ev...)
	}
	k, err := tpm.ReadNodeKey(st.Key)
	var loadErr *KeyLoadError
	switch {
	case errors.As(err, &loadErr):
		f := describe(IDNodeKey, StateLoadFailed, ev)
		f.Why = err.Error()
		return f
	case err != nil:
		return unknown(IDNodeKey, err, ev...)
	}
	return describe(IDNodeKey, StateLoaded, append(ev, Item{keySHA256, k.SHA256}, Item{"attributes", strings.Join(k.Attributes, " ")}))
}

func registrationFact(st *nodeenroll.State, ev []Item) Fact {
	if st.RegistrationGitoid == "" {
		return describe(IDRegistration, StateIncomplete, ev)
	}
	return describe(IDRegistration, StateRecorded, append(ev, Item{itemGitoid, st.RegistrationGitoid}, Item{"tenant", st.TenantID}))
}
