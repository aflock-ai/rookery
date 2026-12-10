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

package cli

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/boundaryjudge"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/buildergrant"
	"github.com/aflock-ai/rookery/cilock/internal/runnersock"
)

// runnerServeGrant is runner-serve's test trust root (cilockd-builder-grant-p2.md §3, option 1): one grant statement
// file, verified by G5 (boundaryjudge.VerifyBuilderGrant, both signatures, each TSA-stamped) under a root, a TSA and
// a platform signer named on the command line, for the node the identity flags name. The identity flags are
// compared with the statement, never trusted in its place. They exist only on the hidden runner-serve entry, which
// signs nothing; node serve never has them, because a root a local operator names is local root granting (L3 §4.5).
type runnerServeGrant struct {
	Statement, Root, TSA, Registration, Tenant, NodeID, Signer, Issuer string
}

// load answers the trust and the file Fetch the flags name, or nil for both when no grant flag was given. The flags
// come all together or not at all.
func (g runnerServeGrant) load() (*buildergrant.Trust, buildergrant.Fetch, error) {
	set := 0
	for _, v := range []string{g.Statement, g.Root, g.TSA, g.Registration, g.Tenant, g.NodeID, g.Signer, g.Issuer} {
		if v != "" {
			set++
		}
	}
	switch set {
	case 0:
		return nil, nil, nil
	case 8:
	default:
		return nil, nil, errors.New("the --grant-* flags are given all together or not at all")
	}
	root, err := readPEMCertsFile(g.Root)
	if err != nil {
		return nil, nil, fmt.Errorf("--grant-root: %w", err)
	}
	tsa, err := readPEMCertsFile(g.TSA)
	if err != nil {
		return nil, nil, fmt.Errorf("--grant-tsa: %w", err)
	}
	trust := &buildergrant.Trust{
		Anchor: root,
		Signer: boundaryjudge.Signer{SAN: g.Signer, Issuer: g.Issuer},
		TSA:    []timestamp.TimestampVerifier{timestamp.NewVerifier(timestamp.VerifyWithCerts(tsa))},
		Node:   boundaryjudge.GrantNode{RegistrationGitoid: g.Registration, TenantID: g.Tenant, NodeID: g.NodeID},
	}
	return trust, grantFileFetch(g.Statement), nil
}

func readPEMCertsFile(path string) ([]*x509.Certificate, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: an operator flag on a hidden test entry
	if err != nil {
		return nil, err
	}
	certs, err := parsePEMCerts(raw)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate in the file")
	}
	return certs, nil
}

// grantFileFetch reads the statement file on every refresh, so a harness can replace it (a revocation, another
// grant). A file that cannot be read is an error, never an absence: the holder then holds nothing.
func grantFileFetch(path string) buildergrant.Fetch {
	return func(context.Context) ([]byte, bool, error) {
		f, err := os.Open(path) //nolint:gosec // G304: an operator flag on a hidden test entry
		if err != nil {
			return nil, false, err
		}
		defer func() { _ = f.Close() }()
		raw, err := io.ReadAll(io.LimitReader(f, boundaryjudge.MaxEnvelope+1))
		if err != nil {
			return nil, false, err
		}
		if len(raw) > boundaryjudge.MaxEnvelope {
			return nil, false, fmt.Errorf("the grant statement is over %d bytes", boundaryjudge.MaxEnvelope)
		}
		return raw, true, nil
	}
}

// startTestGrant reads the grant once, then keeps it fresh (Holder.Run) until ctx ends, logging each
// failed read to errw. It answers the holder (nil without a grant) and a line saying what it holds, for the start
// message.
func startTestGrant(ctx context.Context, trust *buildergrant.Trust, fetch buildergrant.Fetch, errw io.Writer) (*buildergrant.Holder, string) {
	if trust == nil {
		return nil, "no grant"
	}
	logErr := func(err error) { _, _ = fmt.Fprintf(errw, "cilock node runner-serve: builder grant: %v\n", err) }
	h := &buildergrant.Holder{}
	if err := h.Refresh(ctx, fetch, *trust); err != nil {
		logErr(err)
	}
	state := ""
	if g, ok, why := h.Current(); ok {
		state = "test grant " + g.Predicate.GrantID + " verified"
	} else {
		state = why
	}
	go h.Run(ctx, fetch, *trust, buildergrant.Every, logErr) // its first read repeats the one above; a file read is cheap
	return h, state
}

// runnerServeJobs is runner-serve's job state with the matcher (G6) reading the held grant. Without a holder Grant
// stays nil, and every answer says the node holds no builder grant.
func runnerServeJobs(h *buildergrant.Holder, infra []string) *runnersock.Jobs {
	j := &runnersock.Jobs{NewHandle: newRunnerHandle, Now: time.Now, InfraNetworks: map[string]bool{}}
	for _, n := range infra {
		j.InfraNetworks[n] = true
	}
	if h != nil {
		j.Grant = h.Current
	}
	return j
}

// newRunnerHandle is 128 bits from the CSPRNG as 32 lowercase hex.
func newRunnerHandle() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand does not fail on Linux; a handle must never be predictable
	}
	return hex.EncodeToString(b[:])
}
