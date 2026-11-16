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

//go:build pinnedverifier

// jade:ring nightly

package commandrun

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

// The two-release rule as a gate. A release is judged by the cilock pinned in
// deploy/dist/release-verifier.json, a GA older than the tree being released,
// and that cilock refuses a skeleton whose fields it cannot reproduce from the
// companion. So a skeleton and companion this tree produces must verify under
// that pinned GA, or the release gate refuses the release the way nightly
// rehearsal 43570987847 did (cilock 4.6.2 then 4.10.0 against main's output).
//
// The test signs and verifies with the pinned binary itself, over a split this
// tree produced with every field a skeleton has gained since that GA set, under
// a policy pinned at command-run/v0.2 (the type every release policy names).
//
// The binary is the one CILOCK_PINNED_VERIFIER names: the ring planner sets it
// to the pinned cilock it fetched by digest, and the release rehearsal's verify
// job can set it to its digest-checked RELEASE_VERIFIER.
//
// Build tag. The test is compiled only with -tags pinnedverifier, so a plain
// `go test` and the ring's default plan never see it. The ring planner adds the
// tag and CILOCK_PINNED_VERIFIER when a change selects this package through the
// producer paths or deploy/dist/release-verifier.json: it fetches the pinned
// cilock by digest outside the test, because a ring test may not use the network
// (egress guard, #12318). Until that lands the nightly rehearsal's verify gate
// is the only judge.
//
// This is a gate, so it does not skip. The file is linux/amd64 only by its
// name, and a missing CILOCK_PINNED_VERIFIER, a pin that cannot be found or a
// digest that differs is a named failure, PINNED VERIFIER UNAVAILABLE. The one
// way out is a developer's own machine: CILOCK_PINNED_VERIFIER_SKIP_OK=1 skips,
// and is ignored when CI or GITHUB_ACTIONS is set.

// pinnedUnavailable ends the test when the pinned verifier cannot be had: a
// named failure, or a skip only on a developer's machine that asked for one.
func pinnedUnavailable(t *testing.T, format string, args ...any) {
	t.Helper()
	inCI := os.Getenv("CI") != "" || os.Getenv("GITHUB_ACTIONS") != ""
	if !inCI && os.Getenv("CILOCK_PINNED_VERIFIER_SKIP_OK") == "1" {
		t.Skipf("PINNED VERIFIER UNAVAILABLE (skipped: CILOCK_PINNED_VERIFIER_SKIP_OK=1 off CI): "+format, args...)
	}
	t.Fatalf("PINNED VERIFIER UNAVAILABLE: the two-release gate cannot run, so it fails rather than skips: "+format, args...)
}

// pinnedVerifier returns the path of the pinned release cilock: the one the
// ring planner fetched by digest and named in CILOCK_PINNED_VERIFIER.
func pinnedVerifier(t *testing.T) string {
	t.Helper()
	p := os.Getenv("CILOCK_PINNED_VERIFIER")
	if p == "" {
		pinnedUnavailable(t, "CILOCK_PINNED_VERIFIER is not set; the ring planner fetches the cilock pinned in deploy/dist/release-verifier.json by its sha256 and names it there")
	}
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0o111 == 0 {
		pinnedUnavailable(t, "CILOCK_PINNED_VERIFIER=%s is not an executable file (%v)", p, err)
	}
	return p
}

type pinnedFixture struct {
	dir, bin, key, pub, policy, build, companion, subject string
}

func pinnedRun(t *testing.T, bin string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(bin, args...) //nolint:gosec // the digest-checked pinned verifier
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// newPinnedFixture signs a collection holding rc's skeleton, the companion
// beside it, and a policy pinned at command-run/v0.2, all with one throwaway key.
func newPinnedFixture(t *testing.T, bin string, rc *CommandRun) pinnedFixture {
	t.Helper()
	f := pinnedFixture{dir: t.TempDir(), bin: bin}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	write := func(name string, b []byte) string {
		p := filepath.Join(f.dir, name)
		require.NoError(t, os.WriteFile(p, b, 0o600))
		return p
	}
	f.key = write("k.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))
	f.pub = write("k.pub", pubPEM)
	kid := sha256.Sum256(pubPEM)
	keyID := hex.EncodeToString(kid[:])

	artifact := sha256.Sum256([]byte("pinned-verifier-artifact"))
	f.subject = "sha256:" + hex.EncodeToString(artifact[:])
	sig := func(name string, statement any) string {
		raw, err := json.Marshal(statement)
		require.NoError(t, err)
		in := write(name+".stmt.json", raw)
		out := filepath.Join(f.dir, name)
		msg, err := pinnedRun(t, bin, "sign", "--offline", "-f", in, "-t", "application/vnd.in-toto+json", "-k", f.key, "-o", out)
		require.NoError(t, err, msg)
		return out
	}

	now := time.Now().UTC()
	f.build = sig("build.att.json", map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []any{map[string]any{"name": "artifact", "digest": map[string]string{"sha256": hex.EncodeToString(artifact[:])}}},
		"predicateType": "https://aflock.ai/attestation-collection/v0.1",
		"predicate": map[string]any{
			"name": "build",
			"attestations": []any{map[string]any{
				"type":        SkeletonType,
				"attestation": json.RawMessage(rc.traceOut.skeleton),
				"starttime":   now.Add(-time.Minute), "endtime": now,
			}},
		},
	})
	bodySum := sha256.Sum256(rc.traceOut.body)
	var ref struct {
		Meta struct {
			Trace *V02TraceRef `json:"trace"`
		} `json:"_meta"`
	}
	require.NoError(t, json.Unmarshal(rc.traceOut.skeleton, &ref))
	require.NotNil(t, ref.Meta.Trace)
	companionType := attestation.TraceCompanionType
	if ref.Meta.Trace.Type != "" {
		companionType = ref.Meta.Trace.Type
	}
	companion := sig("build.att.json-command-run-command-run-trace.json", map[string]any{
		"_type":         "https://in-toto.io/Statement/v1",
		"subject":       []any{map[string]any{"name": TraceCompanionName, "digest": map[string]string{"sha256": hex.EncodeToString(bodySum[:])}}},
		"predicateType": companionType,
		"predicate":     json.RawMessage(rc.traceOut.body),
	})
	// The signing wrote the companion beside the build envelope under the name
	// the verifier discovers it by.
	f.companion = companion

	policy, err := json.Marshal(map[string]any{
		"expires":    now.Add(24 * time.Hour).Format(time.RFC3339),
		"publickeys": map[string]any{keyID: map[string]any{"keyid": keyID, "key": base64.StdEncoding.EncodeToString(pubPEM)}},
		"steps": map[string]any{"build": map[string]any{
			"name":          "build",
			"functionaries": []any{map[string]any{"type": "publickey", "publickeyid": keyID}},
			"attestations":  []any{map[string]any{"type": "https://aflock.ai/attestations/command-run/v0.2", "regopolicies": []any{}, "aipolicies": []any{}}},
		}},
	})
	require.NoError(t, err)
	in := write("policy.json", policy)
	f.policy = filepath.Join(f.dir, "policy.signed.json")
	msg, err := pinnedRun(t, bin, "sign", "--offline", "-f", in, "-k", f.key, "-o", f.policy)
	require.NoError(t, err, msg)
	return f
}

func (f pinnedFixture) verify(t *testing.T) (string, error) {
	t.Helper()
	cmd := exec.Command(f.bin, "verify", "--offline", "-p", f.policy, "-k", f.pub, "-a", f.build, "-s", f.subject) //nolint:gosec // the pinned verifier
	cmd.Dir = f.dir
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestPinnedReleaseVerifierReadsThisTreesSkeletonAndCompanion(t *testing.T) {
	bin := pinnedVerifier(t)
	rc := newestFieldsRun(t, false)
	f := newPinnedFixture(t, bin, rc)

	out, err := f.verify(t)
	require.NoError(t, err, "the pinned release verifier refused a skeleton and companion this tree produced; "+
		"a field added to the skeleton after that GA must stay behind skeletonNext until a GA reads it:\n%s", out)

	// The gate is not vacuous: the same skeleton with no companion beside it is refused.
	require.NoError(t, os.Remove(f.companion))
	out, err = f.verify(t)
	require.Error(t, err, "a skeleton without its companion must be refused:\n%s", out)
}
