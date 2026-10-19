// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/embeddedtrust"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Path B of docs/design/agent-commit-verification-without-a-human-session.md
// (lane L2): when the binary's embedded trust names the resolved platform as
// its Source, Git verification trusts those roots and nothing else. It reads
// no store, writes no pin and makes no request, and a failure under it is
// final.

func gitCertPEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// embeddedFor bakes p's Fulcio root and its TSA chain under source, the shape
// scripts/release/bake-embedded-trust.py writes: one Root entry per
// certificate, so the TSA leaf and its root are two TSA_ROOT entries.
func embeddedFor(p *gitVerifyPlatform, source string) *embeddedtrust.Trust {
	roots := []embeddedtrust.Root{{Name: "platform-fulcio-1", Kind: embeddedtrust.KindFulcioRoot, PEM: p.bundlePEM}}
	rest := p.tsaChain
	for i := 1; ; i++ {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		roots = append(roots, embeddedtrust.Root{
			Name: fmt.Sprintf("platform-tsa-%d", i), Kind: embeddedtrust.KindTSARoot,
			PEM: string(pem.EncodeToMemory(block)),
		})
	}
	return &embeddedtrust.Trust{Source: source, Roots: roots}
}

// swapGitEmbeddedTrust installs trust (or err) behind the loader seam and
// counts the loads.
func swapGitEmbeddedTrust(t *testing.T, trust *embeddedtrust.Trust, err error) *int {
	t.Helper()
	loads := 0
	swapEmbeddedTrustLoader(t, func() (*embeddedtrust.Trust, error) { loads++; return trust, err })
	return &loads
}

func TestGitVerify_EmbeddedRootsNoNetwork(t *testing.T) {
	for name, source := range map[string]string{"exact": "", "trailing slash": "/", "padded": " "} {
		t.Run(name, func(t *testing.T) {
			p := newGitVerifyPlatform(t)
			gitVerifyEnv(t, "")
			enrollTestAgent(t, p.url)
			swapGitEmbeddedTrust(t, embeddedFor(p, p.url+source), nil)

			out, err := verifyGitSignature(t, p.sign(t, gitVerifyContent), gitVerifyContent)
			require.NoError(t, err)
			assert.Contains(t, out, "[GNUPG:] GOODSIG")
			assert.Contains(t, out, gitVerifySPIFFE)
			assert.Zero(t, p.hits.Load(), "embedded trust makes no request")
			assert.Empty(t, storedAgentPin(t, p.url), "embedded trust writes no pin")
		})
	}
}

// A human with no agent and no session at all verifies a release build's
// signatures too: B needs no store.
func TestGitVerify_EmbeddedRootsNeedNoStore(t *testing.T) {
	p := newGitVerifyPlatform(t)
	gitVerifyEnv(t, p.url)
	swapGitEmbeddedTrust(t, embeddedFor(p, p.url), nil)

	out, err := verifyGitSignature(t, p.sign(t, gitVerifyContent), gitVerifyContent)
	require.NoError(t, err)
	assert.Contains(t, out, "[GNUPG:] GOODSIG")
	assert.Zero(t, p.hits.Load())
}

// The signature chains to a root discovery serves and the agent has pinned,
// but not to the embedded roots: refused, and never retried on path A.
func TestGitVerify_EmbeddedFailureNeverFallsBack(t *testing.T) {
	p := newGitVerifyPlatform(t)
	gitVerifyEnv(t, "")
	enrollTestAgent(t, p.url)
	c, err := auth.LookupAgent(p.url)
	require.NoError(t, err)
	persisted, err := auth.PinAgentTrustBundle(*c, p.pin)
	require.NoError(t, err)
	require.True(t, persisted)

	other := newGitVerifyPlatform(t) // a different Fulcio root and TSA
	swapGitEmbeddedTrust(t, embeddedFor(other, p.url), nil)

	out, err := verifyGitSignature(t, p.sign(t, gitVerifyContent), gitVerifyContent)
	require.Error(t, err)
	assert.NotContains(t, out, "GOODSIG")
	assert.Contains(t, err.Error(), "embedded platform trust")
	assert.Zero(t, p.hits.Load(), "an embedded failure must not reach discovery")
}

// Every error in loading or reading the embedded trust refuses with no
// request, even with a live agent pin that path A would accept.
func TestGitVerify_EmbeddedLoadErrorRefuses(t *testing.T) {
	cases := map[string]func(*gitVerifyPlatform) (*embeddedtrust.Trust, error){
		"load error": func(*gitVerifyPlatform) (*embeddedtrust.Trust, error) {
			return nil, errors.New("parse embedded trust.json: boom")
		},
		"load error with a matching trust": func(p *gitVerifyPlatform) (*embeddedtrust.Trust, error) {
			return embeddedFor(p, p.url), errors.New("parse embedded trust.json: boom")
		},
		"unparseable Fulcio root": func(p *gitVerifyPlatform) (*embeddedtrust.Trust, error) {
			tr := embeddedFor(p, p.url)
			tr.Roots[0].PEM = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
			return tr, nil
		},
		"unparseable TSA root": func(p *gitVerifyPlatform) (*embeddedtrust.Trust, error) {
			tr := embeddedFor(p, p.url)
			tr.Roots[1].PEM = "not pem"
			return tr, nil
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			p := newGitVerifyPlatform(t)
			gitVerifyEnv(t, "")
			enrollTestAgent(t, p.url)
			trust, loadErr := mk(p)
			swapGitEmbeddedTrust(t, trust, loadErr)

			out, err := verifyGitSignature(t, p.sign(t, gitVerifyContent), gitVerifyContent)
			require.Error(t, err)
			assert.NotContains(t, out, "GOODSIG")
			assert.Contains(t, err.Error(), "embedded")
			assert.Zero(t, p.hits.Load())
			assert.Empty(t, storedAgentPin(t, p.url))
		})
	}
}

// An empty pool after the self-signed split, or no TSA root, refuses: an
// empty pool is never read as "B does not apply".
func TestGitVerify_EmbeddedNoSelfSignedRootRefuses(t *testing.T) {
	cases := map[string]func(*gitVerifyPlatform, *x509.Certificate) []embeddedtrust.Root{
		"only an intermediate": func(p *gitVerifyPlatform, inter *x509.Certificate) []embeddedtrust.Root {
			return []embeddedtrust.Root{
				{Name: "fulcio", Kind: embeddedtrust.KindFulcioRoot, PEM: gitCertPEM(inter)},
				{Name: "tsa", Kind: embeddedtrust.KindTSARoot, PEM: string(p.tsaChain)},
			}
		},
		"no Fulcio root": func(p *gitVerifyPlatform, _ *x509.Certificate) []embeddedtrust.Root {
			return []embeddedtrust.Root{{Name: "tsa", Kind: embeddedtrust.KindTSARoot, PEM: string(p.tsaChain)}}
		},
		"no TSA root": func(p *gitVerifyPlatform, _ *x509.Certificate) []embeddedtrust.Root {
			return []embeddedtrust.Root{{Name: "fulcio", Kind: embeddedtrust.KindFulcioRoot, PEM: p.bundlePEM}}
		},
	}
	for name, roots := range cases {
		t.Run(name, func(t *testing.T) {
			p := newGitVerifyPlatform(t)
			gitVerifyEnv(t, "")
			enrollTestAgent(t, p.url)
			_, inter := mintGitTestLeaf(t, p.fulcioRoot, p.fulcioKey, func(c *x509.Certificate) {
				c.IsCA, c.KeyUsage = true, x509.KeyUsageCertSign
			})
			swapGitEmbeddedTrust(t, &embeddedtrust.Trust{Source: p.url, Roots: roots(p, inter)}, nil)

			out, err := verifyGitSignature(t, p.sign(t, gitVerifyContent), gitVerifyContent)
			require.Error(t, err)
			assert.NotContains(t, out, "GOODSIG")
			assert.Contains(t, err.Error(), "embedded")
			assert.Zero(t, p.hits.Load())
		})
	}
}

// On a GA binary at prod, a human's session pin is neither read nor written.
func TestGitVerify_EmbeddedWinsOverHumanPin(t *testing.T) {
	p := newGitVerifyPlatform(t)
	gitVerifyEnv(t, p.url)
	stale := hex.EncodeToString(make([]byte, 32))
	saveHumanSession(t, p.url, stale, time.Now().Add(time.Hour))
	swapGitEmbeddedTrust(t, embeddedFor(p, p.url), nil)

	out, err := verifyGitSignature(t, p.sign(t, gitVerifyContent), gitVerifyContent)
	require.NoError(t, err)
	assert.Contains(t, out, "[GNUPG:] GOODSIG")
	human, err := auth.LookupAny(p.url)
	require.NoError(t, err)
	assert.Equal(t, stale, human.TrustBundleSPKI, "the human pin is unchanged")
	assert.Zero(t, p.hits.Load())
}

// A Source naming another platform, or no platform, is not this platform's
// trust: verification takes path A (staging never trusts itself for prod).
func TestGitVerify_EmbeddedSourceMismatchUsesPin(t *testing.T) {
	for name, source := range map[string]string{
		"other platform": "https://staging.example.com",
		"empty source":   "",
		"prefix":         "PREFIX", // the platform URL plus a suffix
	} {
		t.Run(name, func(t *testing.T) {
			p := newGitVerifyPlatform(t)
			gitVerifyEnv(t, "")
			enrollTestAgent(t, p.url)
			if source == "PREFIX" {
				source = p.url + "0"
			}
			// The embedded roots would refuse this signature, so GOODSIG proves
			// they were not used.
			swapGitEmbeddedTrust(t, embeddedFor(newGitVerifyPlatform(t), source), nil)

			out, err := verifyGitSignature(t, p.sign(t, gitVerifyContent), gitVerifyContent)
			require.NoError(t, err)
			assert.Contains(t, out, "[GNUPG:] GOODSIG")
			assert.EqualValues(t, 2, p.hits.Load(), "path A: discovery and the TSA chain")
			assert.Equal(t, p.pin, storedAgentPin(t, p.url))
		})
	}
}

// CILOCK_NO_EMBEDDED_TRUST opts out before the embedded trust is read.
func TestGitVerify_NoEmbeddedTrustEnvOptsOut(t *testing.T) {
	p := newGitVerifyPlatform(t)
	gitVerifyEnv(t, "")
	t.Setenv("CILOCK_NO_EMBEDDED_TRUST", "1")
	enrollTestAgent(t, p.url)
	loads := swapGitEmbeddedTrust(t, embeddedFor(newGitVerifyPlatform(t), p.url), nil)

	out, err := verifyGitSignature(t, p.sign(t, gitVerifyContent), gitVerifyContent)
	require.NoError(t, err)
	assert.Contains(t, out, "[GNUPG:] GOODSIG")
	assert.Zero(t, *loads, "the opt-out is checked first")
	assert.EqualValues(t, 2, p.hits.Load())
}

func TestGitVerify_EmbeddedTamperedPayloadRefused(t *testing.T) {
	p := newGitVerifyPlatform(t)
	gitVerifyEnv(t, p.url)
	swapGitEmbeddedTrust(t, embeddedFor(p, p.url), nil)

	out, err := verifyGitSignature(t, p.sign(t, gitVerifyContent), []byte("tree deadbeef\nauthor attacker\n"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "verify Git signature at trusted timestamp", "refused by the signature check, not before it")
	assert.NotContains(t, out, "GOODSIG")
}

// The design's open rotation question (§What could go wrong): a TSA leaf
// reissued under the same root, after the binary was baked with the old
// leaf and the root, still verifies.
func TestGitVerify_EmbeddedTSALeafReissuedUnderSameRootVerifies(t *testing.T) {
	p := newGitVerifyPlatform(t)
	gitVerifyEnv(t, p.url)
	// Bake the old TSA leaf and the root, then issue a new leaf under the
	// same root.
	swapGitEmbeddedTrust(t, embeddedFor(p, p.url), nil)
	p.useTSARoot(t, p.fulcioRoot, p.fulcioKey)

	out, err := verifyGitSignature(t, p.sign(t, gitVerifyContent), gitVerifyContent)
	require.NoError(t, err)
	assert.Contains(t, out, "[GNUPG:] GOODSIG")
}
