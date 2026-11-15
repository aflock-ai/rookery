// jade:ring local

// Package pagefaulte2e holds the end-to-end differential for the page-fault
// switch: a real Policy.Verify over a collection carrying a real command-run/v0.3
// skeleton (commandrun.SkeletonDecoder, decoded through the attestor registry),
// with CILOCK_PAGEFAULT_INPUT off and on. The attestation/policy package cannot
// import the plugin, so its own differential uses a fake hydrator; this one
// closes that gap with the real one.
package pagefaulte2e

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/stretchr/testify/require"
)

const (
	deployType = "https://example.com/deploy/v1"
	childEnv   = "PAGEFAULT_E2E_CHILD"
	marker     = "E2E-OUTCOME "
)

// fx reads a committed fixture; the table is built before any *testing.T
// exists, so a missing file panics with its path.
func fx(name string) []byte {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "plugins", "attestors", "commandrun", "testdata", "e2e", name))
	if err != nil {
		panic(err)
	}
	return b
}

// swap replaces old with new once and panics when the fixture no longer holds old.
func swap(b []byte, old, new string) []byte {
	if !bytes.Contains(b, []byte(old)) {
		panic("fixture does not hold " + old)
	}
	return bytes.Replace(b, []byte(old), []byte(new), 1)
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

const noShadow = `package e2e.noshadow

deny[msg] {
	input.paths[_] == "/etc/shadow"
	msg := "the build opened /etc/shadow"
}
`

// deployReads reads the build trace through attestationsFrom. The shared header
// h0000.h is in the honest trace, so the first policy denies and the second
// (a path no trace holds) passes.
func deployRego(path string) string {
	return fmt.Sprintf(`package e2e.deploy

deny[msg] {
	input.steps.build[%q].paths[_] == %q
	msg := "deploy refused: the build trace holds %s"
}
`, commandrun.Type, path, path)
}

type mutation struct {
	name     string
	skeleton func() []byte
	bodies   func() map[string][]byte
}

func mutations() []mutation {
	honestSk := func() []byte { return fx("honest.skeleton.json") }
	honestBody := fx("honest.companion.json")
	shadowBody := fx("shadow.companion.json")
	// The skeleton names the honest companion's digest in every mutation but the
	// shadow trace, so the bodies are keyed by that digest.
	under := func(digest string, b []byte) func() map[string][]byte {
		return func() map[string][]byte { return map[string][]byte{digest: b} }
	}
	hd, sd := sha(honestBody), sha(shadowBody)
	return []mutation{
		{"honest", honestSk, under(hd, honestBody)},
		{"shadow trace", func() []byte { return fx("shadow.skeleton.json") }, under(sd, shadowBody)},
		{"missing companion", honestSk, func() map[string][]byte { return nil }},
		{"corrupt companion", honestSk, func() map[string][]byte {
			b := bytes.Clone(honestBody)
			b[len(b)/2] ^= 0xff
			return map[string][]byte{hd: b}
		}},
		{"companion of another run", honestSk, under(hd, shadowBody)},
		{"truncated companion", honestSk, under(hd, honestBody[:len(honestBody)/2])},
		{"padded companion", honestSk, under(hd, append(bytes.Clone(honestBody), ' '))},
		{"forged skeleton (claimed size)", func() []byte { return swap(honestSk(), `"bytes":29549`, `"bytes":29548`) }, under(hd, honestBody)},
		{"forged skeleton (claimed processes)", func() []byte { return swap(honestSk(), `"processes":30`, `"processes":31`) }, under(hd, honestBody)},
		{"forged skeleton (digest)", func() []byte { return swap(honestSk(), hd[:8], "deadbeef") }, under(hd, honestBody)},
	}
}

type outcome struct {
	Pass     bool
	Err      string
	Rejected map[string][]string
	Passed   map[string]int
	Hydrated string `json:"-"` // concrete type of the build trace, asserted separately
}

type policyCase struct {
	name  string
	steps func(keyID string) map[string]policy.Step
}

func policyCases() []policyCase {
	build := func(keyID string) policy.Step {
		return policy.Step{Name: "build", Functionaries: []policy.Functionary{{PublicKeyID: keyID}},
			Attestations: []policy.Attestation{{Type: commandrun.Type, RegoPolicies: []policy.RegoPolicy{{Name: "no-shadow", Module: []byte(noShadow)}}}}}
	}
	deploy := func(keyID, path string) policy.Step {
		return policy.Step{Name: "deploy", Functionaries: []policy.Functionary{{PublicKeyID: keyID}}, AttestationsFrom: []string{"build"},
			Attestations: []policy.Attestation{{Type: deployType, RegoPolicies: []policy.RegoPolicy{{Name: "deploy", Module: []byte(deployRego(path))}}}}}
	}
	return []policyCase{
		{"build only", func(k string) map[string]policy.Step { return map[string]policy.Step{"build": build(k)} }},
		{"deploy reads the trace, finds a path", func(k string) map[string]policy.Step {
			return map[string]policy.Step{"build": build(k), "deploy": deploy(k, "/usr/include/shared/h0000.h")}
		}},
		{"deploy reads the trace, path absent", func(k string) map[string]policy.Step {
			return map[string]policy.Step{"build": build(k), "deploy": deploy(k, "/nowhere/at/all")}
		}},
	}
}

func collection(t *testing.T, skeleton []byte) (attestation.Collection, []byte, error) {
	predicate, err := json.Marshal(map[string]any{"name": "build", "attestations": []any{
		map[string]any{"type": commandrun.SkeletonType, "attestation": json.RawMessage(skeleton)}}})
	require.NoError(t, err)
	payload, err := json.Marshal(intoto.Statement{Type: intoto.StatementType, PredicateType: attestation.CollectionType, Predicate: predicate})
	require.NoError(t, err)
	var c attestation.Collection
	return c, payload, json.Unmarshal(predicate, &c)
}

func run(t *testing.T, mu mutation, pc policyCase) outcome {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	v := cryptoutil.NewECDSAVerifier(&priv.PublicKey, crypto.SHA256)
	keyID, err := v.KeyID()
	require.NoError(t, err)

	coll, payload, derr := collection(t, mu.skeleton())
	if derr != nil {
		// A skeleton the decoder refuses never reaches the gate; the outcome is the refusal.
		return outcome{Err: "decode: " + derr.Error()}
	}
	cvr := source.CollectionVerificationResult{
		Verifiers: []cryptoutil.Verifier{v},
		CollectionEnvelope: source.CollectionEnvelope{
			Collection: coll,
			Statement:  intoto.Statement{PredicateType: attestation.CollectionType},
		},
	}
	cvr.Envelope.Payload = payload
	deployCVR := source.CollectionVerificationResult{
		Verifiers: []cryptoutil.Verifier{v},
		CollectionEnvelope: source.CollectionEnvelope{
			Collection: attestation.Collection{Name: "deploy", Attestations: []attestation.CollectionAttestation{{Type: deployType, Attestation: attestation.NewRawAttestation(deployType, json.RawMessage(`{}`))}}},
			Statement:  intoto.Statement{PredicateType: attestation.CollectionType},
		},
	}
	src := &fixedSource{byStep: map[string][]source.CollectionVerificationResult{"build": {cvr}, "deploy": {deployCVR}}}
	p := policy.Policy{Expires: metav1.Time{Time: time.Now().Add(time.Hour)}, Steps: pc.steps(keyID)}
	pass, results, verr := p.Verify(context.Background(), policy.WithVerifiedSource(src), policy.WithSubjectDigests([]string{"sha256:abc"}),
		policy.WithMaterialManifests(mu.bodies()))
	o := outcome{Pass: pass, Rejected: map[string][]string{}, Passed: map[string]int{}}
	if verr != nil {
		o.Err = verr.Error()
	}
	for name, r := range results {
		for _, rej := range r.Rejected {
			o.Rejected[name] = append(o.Rejected[name], rej.Reason.Error())
		}
		sort.Strings(o.Rejected[name])
		o.Passed[name] = len(r.Passed)
	}
	if b := results["build"]; len(b.Passed) > 0 {
		hc, err := b.Passed[0].HydratedCollection()
		require.NoError(t, err)
		o.Hydrated = fmt.Sprintf("%T", hc.Attestations[0].Attestation)
	}
	return o
}

type fixedSource struct {
	byStep map[string][]source.CollectionVerificationResult
}

func (s *fixedSource) Search(_ context.Context, step string, _ []string, _ []string) ([]source.CollectionVerificationResult, error) {
	return s.byStep[step], nil
}
func (s *fixedSource) SearchByPredicateType(context.Context, []string, []string) ([]source.StatementEnvelope, error) {
	return nil, nil
}

// TestPageFaultE2EChild runs the matrix in a process whose switch was set by the
// environment (the switch is read once at init) and prints the outcomes.
func TestPageFaultE2EChild(t *testing.T) {
	if os.Getenv(childEnv) == "" {
		t.Skip("run by TestPageFaultE2EMatchesEager")
	}
	out := map[string]outcome{}
	hydrated := map[string]string{}
	for _, mu := range mutations() {
		for _, pc := range policyCases() {
			o := run(t, mu, pc)
			key := mu.name + " / " + pc.name
			out[key] = o
			hydrated[key] = o.Hydrated
		}
	}
	b, err := json.Marshal(map[string]any{"outcomes": out, "hydrated": hydrated})
	require.NoError(t, err)
	fmt.Println(marker + string(b))
}

func child(t *testing.T, on bool) (map[string]outcome, map[string]string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestPageFaultE2EChild$", "-test.count=1")
	env := append(os.Environ(), childEnv+"=1")
	if on {
		env = append(env, "CILOCK_PAGEFAULT_INPUT=1")
	} else {
		env = append(env, "CILOCK_PAGEFAULT_INPUT=")
	}
	cmd.Env = env
	raw, err := cmd.CombinedOutput()
	require.NoError(t, err, string(raw))
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, marker) {
			var got struct {
				Outcomes map[string]outcome
				Hydrated map[string]string
			}
			require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(line, marker)), &got))
			return got.Outcomes, got.Hydrated
		}
	}
	t.Fatalf("no outcome from child (on=%v):\n%s", on, raw)
	return nil, nil
}

func TestPageFaultE2EMatchesEager(t *testing.T) {
	off, offHydrated := child(t, false)
	on, onHydrated := child(t, true)
	require.Equal(t, len(off), len(on))
	require.NotEmpty(t, off)

	passes, refusals, lazyRan := 0, 0, 0
	for key, want := range off {
		got := on[key]
		require.Equal(t, want, got, "%s: verdict, refusal text or per-step result differs with the switch on", key)
		if want.Pass {
			passes++
		} else {
			refusals++
		}
		if h := offHydrated[key]; h != "" {
			require.Equal(t, "*commandrun.CommandRun", h, "%s: the switch-off run must hydrate the typed run", key)
			require.NotEqual(t, h, onHydrated[key], "%s: the switch-on run must hydrate the lazy view", key)
			lazyRan++
		}
	}
	// The matrix must hold both outcomes and must have exercised the lazy path.
	require.Positive(t, passes)
	require.Positive(t, refusals)
	require.Positive(t, lazyRan)
	// A trace that opens /etc/shadow is denied by the rule over the tree, not for lack of one.
	d := on["shadow trace / build only"]
	require.False(t, d.Pass)
	require.Contains(t, strings.Join(d.Rejected["build"], "\n"), "/etc/shadow")
	// The honest trace passes build-only, and the attestationsFrom reader sees it.
	require.True(t, on["honest / build only"].Pass)
	require.False(t, on["honest / deploy reads the trace, finds a path"].Pass)
	require.Contains(t, strings.Join(on["honest / deploy reads the trace, finds a path"].Rejected["deploy"], "\n"), "deploy refused")
	require.True(t, on["honest / deploy reads the trace, path absent"].Pass)
	for key, o := range on {
		if strings.HasSuffix(key, "/ build only") {
			t.Logf("%-45s pass=%v err=%q rejected=%.110q", key, o.Pass, o.Err, strings.Join(o.Rejected["build"], "|"))
		}
	}
	t.Logf("%d cases: %d pass, %d refused, lazy path ran on %d, identical to the typed run", len(off), passes, refusals, lazyRan)
}
