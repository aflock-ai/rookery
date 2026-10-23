// jade:ring local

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

package boundaryjudge

import (
	"context"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

type fakeSource struct {
	receipt, registration           []byte
	receiptErr, registrationErr     error
	receiptFound, registrationFound bool
	tenants, keys                   []string
}

func (f *fakeSource) Receipt(_ context.Context, tenant, _ string) ([]byte, bool, error) {
	f.tenants = append(f.tenants, tenant)
	return f.receipt, f.receiptFound, f.receiptErr
}

func (f *fakeSource) LiveRegistration(_ context.Context, tenant, key string) ([]byte, bool, error) {
	f.tenants, f.keys = append(f.tenants, tenant), append(f.keys, key)
	return f.registration, f.registrationFound, f.registrationErr
}

// "Could not read" is an error and never evidence; "verified absent" is no
// evidence and no error. Every read names the collection leaf's tenant.
func TestFetchSeparatesAbsentFromUnreadable(t *testing.T) {
	nodeKey := strings.Repeat("d", 64)
	raw := signedStatement(t, nodeevidence.BoundaryV6PredicateType, map[string]string{
		nodeevidence.SubjectNodeKey: nodeKey, nodeevidence.SubjectSessionKey: strings.Repeat("e", 64),
	})
	g := gitoidHex(t, raw)
	reg := signedStatement(t, nodeevidence.RegistrationPredicateType, map[string]string{nodeevidence.SubjectNodeKey: nodeKey})
	down := errors.New("store down")
	fetch := func(src *fakeSource, receipts ...string) (Evidence, error) {
		return Fetch(context.Background(), receipts, testTenant, src, nil, Signer{}, nil)
	}

	ev, err := fetch(&fakeSource{receiptErr: down}, g)
	require.ErrorIs(t, err, down, "an unreadable receipt is an error")
	require.Empty(t, ev.ReceiptGitoid)

	ev, err = fetch(&fakeSource{}, g)
	require.NoError(t, err, "an absent receipt is not an error")
	require.Equal(t, nodeevidence.RevocationUnknown, ev.Registration.Revocation)
	require.Empty(t, ev.ReceiptGitoid)

	src := &fakeSource{receipt: raw, receiptFound: true, registrationErr: down}
	ev, err = fetch(src, g)
	require.ErrorIs(t, err, down, "an unreadable registration is an error")
	require.NotEqual(t, nodeevidence.RevocationActive, ev.Registration.Revocation)
	require.Equal(t, []string{testTenant, testTenant}, src.tenants)
	require.Equal(t, []string{nodeKey}, src.keys, "the receipt's node key")

	ev, err = fetch(&fakeSource{receipt: raw, receiptFound: true}, g)
	require.NoError(t, err, "no live registration is not an error")
	require.Equal(t, nodeevidence.RevocationUnknown, ev.Registration.Revocation, "an unserved registration is never active")
	require.Equal(t, gitoidPrefix+g, ev.ReceiptGitoid)

	ev, err = fetch(&fakeSource{receipt: raw, receiptFound: true, registration: reg, registrationFound: true}, g)
	require.NoError(t, err)
	require.Equal(t, nodeevidence.RevocationActive, ev.Registration.Revocation)
	require.Equal(t, gitoidPrefix+gitoidHex(t, reg), ev.RegistrationGitoid)

	for name, receipts := range map[string][]string{
		"no receipt":   nil,
		"two receipts": {g, g},
		"not a gitoid": {"zz"},
	} {
		src := &fakeSource{receiptErr: down}
		ev, err := fetch(src, receipts...)
		require.NoError(t, err, name)
		require.Empty(t, src.tenants, "%s: nothing is read", name)
		require.Empty(t, ev.ReceiptGitoid, name)
	}
	src = &fakeSource{receiptErr: down}
	_, err = Fetch(context.Background(), []string{g}, "", src, nil, Signer{}, nil)
	require.NoError(t, err)
	require.Empty(t, src.tenants, "a leaf naming no tenant reads nothing")
}

// A collection no signature of which verifies under the anchor is not judged.
func TestJudgeCollectionNeedsAVerifiedSigner(t *testing.T) {
	leaf := agentLeaf(t)
	raw := signedStatement(t, "https://aflock.ai/attestation-collection/v0.1", nil)
	for name, tc := range map[string]struct {
		raw    []byte
		anchor []*x509.Certificate
	}{
		"no anchor":                 {raw, nil},
		"bytes that do not decode":  {[]byte("{"), []*x509.Certificate{leaf}},
		"signed by a key, no chain": {raw, []*x509.Certificate{leaf}},
	} {
		_, err := JudgeCollection(context.Background(), tc.raw, &fakeSource{}, tc.anchor, Signer{}, nil, now)
		require.ErrorIs(t, err, ErrUnverified, name)
	}
}
