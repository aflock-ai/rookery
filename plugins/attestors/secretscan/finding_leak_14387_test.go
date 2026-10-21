// jade:ring local

// Copyright 2025 The Witness Contributors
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

package secretscan

// Adversarial tests for #14387: a signed secretscan attestation must not let its
// reader recover, or CONFIRM, any secret it reports. The attacker modelled here
// holds the serialized attestation (it is signed and stored in Archivista, so it
// is durable and widely readable) and possibly a candidate secret. They win if
// any of these appear anywhere in the bytes:
//
//   - any leading part of the secret of 4 or more characters (a prefix leaks the
//     random characters right after a structural marker: AKIA, ghp_);
//   - any 8-character window of the secret's random body;
//   - a plain, unkeyed hash of the secret (sha256, sha1, md5, sha512, or a gitoid),
//     as hex or base64: hashing a guess and grepping the attestation confirms it,
//     and for a low-entropy password the guess comes from a dictionary;
//   - a base64 or hex encoding of the secret.
//
// The secrets are built at run time from a seeded generator so no real-looking
// credential is committed (push protection and the repo's own gitleaks pass would
// both flag a literal), and so each run tests the same values.

import (
	"crypto"
	"crypto/md5"  //nolint:gosec // the attacker's hash, not ours
	"crypto/sha1" //nolint:gosec // the attacker's hash, not ours
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/rand"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/stretchr/testify/require"
)

const (
	leakMinPrefix = 4 // shortest leading part of a secret that counts as a leak
	leakWindow    = 8 // width of the body windows that count as a leak
)

// leakCase is one secret planted in a product file. Value is the whole secret as
// gitleaks or the env-value matcher would capture it; Body is its random part,
// the part whose windows must never appear.
type leakCase struct {
	Name  string
	Value string
	Body  string
	// File is the product file content that plants the secret.
	File string
	// Env, when set, is exported for the run so the env-value matcher (the only
	// route that catches a low-entropy password) knows the value is sensitive.
	Env string
	// RulePrefix identifies the finding this case must produce, so the leak
	// assertions cannot pass vacuously on a scan that found nothing.
	RulePrefix string
}

func leakRand(seed int64, alphabet string, n int) string {
	r := rand.New(rand.NewSource(seed)) //nolint:gosec // deterministic fixture, not a key
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.Intn(len(alphabet))]
	}
	return string(b)
}

func leakCases() []leakCase {
	const (
		upperB32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
		alnum    = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
		b64url   = alnum + "-_"
	)

	awsBody := leakRand(14387, upperB32, 16)
	aws := "AK" + "IA" + awsBody

	patBody := leakRand(14388, alnum, 36)
	pat := "gh" + "p_" + patBody

	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"` + leakRand(14389, alnum, 24) + `","iat":1760918400}`))
	sig := leakRand(14390, b64url, 43)
	jwt := header + "." + payload + "." + sig

	keyBytes := []byte(leakRand(14391, alnum, 600))
	keyB64 := base64.StdEncoding.EncodeToString(keyBytes)
	var lines []string
	for len(keyB64) > 64 {
		lines = append(lines, keyB64[:64])
		keyB64 = keyB64[64:]
	}
	lines = append(lines, keyB64)
	pemBody := strings.Join(lines, "\n")
	armor := "RSA PRI" + "VATE KEY"
	pem := "-----BEGIN " + armor + "-----\n" + pemBody + "\n-----END " + armor + "-----"

	// Low entropy on purpose: no pattern rule fires on it, and a dictionary
	// attack against a plain hash of it succeeds in seconds.
	password := "Winter" + "2024!" + "Pass"

	return []leakCase{
		{Name: "aws-access-key", Value: aws, Body: awsBody,
			File: "aws_access_key_id = " + aws + "\n", RulePrefix: "aws"},
		{Name: "github-pat", Value: pat, Body: patBody,
			File: "token: " + pat + "\n", RulePrefix: "github"},
		{Name: "jwt", Value: jwt, Body: payload + "." + sig,
			File: "Authorization: Bearer " + jwt + "\n", RulePrefix: "jwt"},
		{Name: "pem-private-key", Value: pem, Body: strings.ReplaceAll(pemBody, "\n", ""),
			File: pem + "\n", RulePrefix: "private-key"},
		{Name: "low-entropy-password", Value: password, Body: password,
			// Plain and base64: the base64 line drives the decoded-content path,
			// which builds its own Match string (envscan.go).
			File: "db_conn_secret: " + password + "\nencoded: " +
				base64.StdEncoding.EncodeToString([]byte(password)) + "\n",
			Env: "SSC14387_DB_PASSWORD", RulePrefix: "witness-"},
	}
}

// leakNeedles returns every string whose presence in the attestation is a leak,
// each labelled with why.
func leakNeedles(t *testing.T, c leakCase) map[string]string {
	t.Helper()
	needles := map[string]string{}
	v := []byte(c.Value)

	for n := leakMinPrefix; n <= len(c.Value); n++ {
		needles[c.Value[:n]] = "prefix of the secret"
	}
	for i := 0; i+leakWindow <= len(c.Body); i++ {
		needles[c.Body[i:i+leakWindow]] = "8-char window of the secret's random body"
	}

	s256 := sha256.Sum256(v)
	s1 := sha1.Sum(v) //nolint:gosec // attacker's hash
	m5 := md5.Sum(v)  //nolint:gosec // attacker's hash
	s512 := sha512.Sum512(v)
	for name, sum := range map[string][]byte{"sha256": s256[:], "sha1": s1[:], "md5": m5[:], "sha512": s512[:]} {
		needles[hex.EncodeToString(sum)] = "plain " + name + " of the secret (hex)"
		needles[strings.ToUpper(hex.EncodeToString(sum))] = "plain " + name + " of the secret (HEX)"
		needles[base64.StdEncoding.EncodeToString(sum)] = "plain " + name + " of the secret (base64)"
		needles[base64.RawURLEncoding.EncodeToString(sum)] = "plain " + name + " of the secret (base64url)"
	}
	gitoids, err := cryptoutil.CalculateDigestSetFromBytes(v, []cryptoutil.DigestValue{
		{Hash: crypto.SHA256, GitOID: true}, {Hash: crypto.SHA1, GitOID: true},
	})
	require.NoError(t, err)
	for _, d := range gitoids {
		needles[d] = "unkeyed gitoid of the secret"
	}

	needles[base64.StdEncoding.EncodeToString(v)] = "base64 of the secret"
	needles[base64.RawStdEncoding.EncodeToString(v)] = "unpadded base64 of the secret"
	needles[base64.RawURLEncoding.EncodeToString(v)] = "base64url of the secret"
	needles[hex.EncodeToString(v)] = "hex of the secret"
	needles[strings.ToUpper(hex.EncodeToString(v))] = "HEX of the secret"
	if esc := url.QueryEscape(c.Value); esc != c.Value {
		needles[esc] = "url-escaped secret"
	}
	return needles
}

// attestLeakCase runs product + secretscan over a directory holding the case's
// file, with the library's default hash set (sha256 plus both gitoids, the set a
// caller gets without --hashes), and returns every completed attestor's JSON.
func attestLeakCase(t *testing.T, c leakCase) (*Attestor, []byte) {
	t.Helper()
	if c.Env != "" {
		t.Setenv(c.Env, c.Value)
	}
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "planted.txt"), []byte(c.File), 0o600))

	scan := New()
	ctx, err := attestation.NewContext("leak-14387",
		[]attestation.Attestor{product.New(), scan},
		attestation.WithWorkingDir(dir),
	)
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())

	var all []byte
	for _, done := range ctx.CompletedAttestors() {
		require.NoError(t, done.Error, "attestor %s failed", done.Attestor.Name())
		b, err := json.Marshal(done.Attestor)
		require.NoError(t, err)
		all = append(all, b...)
		all = append(all, '\n')
	}
	return scan, all
}

// TestFindingNeverLeaksSecret_14387 is the property #14387 asks for. It is RED on
// the v0.1 predicate: Finding.Match carries the first 8 characters of the match
// and Finding.Secret carries unkeyed sha256 and gitoid digests of the value.
func TestFindingNeverLeaksSecret_14387(t *testing.T) {
	for _, c := range leakCases() {
		t.Run(c.Name, func(t *testing.T) {
			scan, attested := attestLeakCase(t, c)

			found := false
			for _, f := range scan.Findings {
				t.Logf("finding rule=%s location=%s encodingPath=%v", f.RuleID, f.Location, f.EncodingPath)
				if strings.HasPrefix(f.RuleID, c.RulePrefix) {
					found = true
				}
			}
			require.True(t, found, "precondition: no %q finding, so the leak assertions below would pass vacuously; findings: %+v",
				c.RulePrefix, scan.Findings)

			doc := string(attested)
			leaks := 0
			for needle, why := range leakNeedles(t, c) {
				if strings.Contains(doc, needle) {
					leaks++
					if leaks <= 10 {
						t.Errorf("attestation leaks %s: %q", why, needle)
					}
				}
			}
			if leaks > 10 {
				t.Errorf("... and %d more leaks", leaks-10)
			}
		})
	}
}
