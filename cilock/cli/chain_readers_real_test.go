// jade:ring local

package cli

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

// The chain readers (requireArtifactBinding, addProducedDigests,
// appendCollectionBindings, passedCollectionObservations, and the artifactsFrom
// and chain-reach readers behind Policy.Verify) read a passed collection through
// ChainCollection. Held here to HydratedCollection with the real
// commandrun.SkeletonDecoder (the policy package can only use a fake), over
// mutated companions and skeletons, with the page-fault switch off and on (one
// process each: the switch is read at init).

const (
	crdChild  = "CHAIN_READERS_REAL_CHILD"
	crdMarker = "CRD-OUTCOME "
)

func crdFixture(name string) []byte {
	b, err := os.ReadFile(filepath.Join("..", "..", "plugins", "attestors", "commandrun", "testdata", "e2e", name))
	if err != nil {
		panic(err)
	}
	return b
}

func crdSha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

type crdMutation struct {
	name     string
	skeleton []byte
	bodies   map[string][]byte
}

func crdMutations() []crdMutation {
	sk, body, shadow := crdFixture("honest.skeleton.json"), crdFixture("honest.companion.json"), crdFixture("shadow.companion.json")
	hd := crdSha(body)
	flip := bytes.Clone(body)
	flip[len(flip)/2] ^= 0xff
	forged := bytes.Replace(sk, []byte(`"processes":30`), []byte(`"processes":31`), 1)
	if bytes.Equal(forged, sk) {
		panic("fixture no longer holds the claimed process count")
	}
	return []crdMutation{
		{"honest", sk, map[string][]byte{hd: body}},
		{"shadow trace", crdFixture("shadow.skeleton.json"), map[string][]byte{crdSha(shadow): shadow}},
		{"missing companion", sk, nil},
		{"corrupt companion", sk, map[string][]byte{hd: flip}},
		{"companion of another run", sk, map[string][]byte{hd: shadow}},
		{"truncated companion", sk, map[string][]byte{hd: body[:len(body)/2]}},
		{"forged skeleton", forged, map[string][]byte{hd: body}},
	}
}

type crdOutcome struct {
	Pass     bool
	Rejected string
	Facts    string
	// Types is the concrete attestor type ChainCollection and HydratedCollection
	// return for the trace. It differs by design between the switch off and on,
	// so it is compared separately from the rest of the outcome.
	Types string
}

// crdFacts is what the chain readers read of a collection.
func crdFacts(c attestation.Collection) string {
	keys := func(m map[string]cryptoutil.DigestSet) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	var b strings.Builder
	for _, a := range c.Attestations {
		_, m := a.Attestation.(attestation.Materialer)
		_, p := a.Attestation.(attestation.Producer)
		_, s := a.Attestation.(attestation.Subjecter)
		_, r := a.Attestation.(attestation.BackReffer)
		fmt.Fprintf(&b, "attestor materialer=%v producer=%v subjecter=%v backreffer=%v\n", m, p, s, r)
	}
	fmt.Fprintf(&b, "subjects=%v artifacts=%v materials=%v backrefs=%v conflicts=%v/%v inline=%v withheld=%v leaves=%v",
		keys(c.Subjects()), keys(c.Artifacts()), keys(c.Materials()), keys(c.BackRefs()),
		c.ConflictingArtifacts(true), c.ConflictingArtifacts(false), c.HasInlineMaterials(), c.MaterialManifestWithheld(), c.VerifyInlineLeaves())
	return b.String()
}

func crdRun(t *testing.T, mu crdMutation) crdOutcome {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	v := cryptoutil.NewECDSAVerifier(&priv.PublicKey, crypto.SHA256)
	keyID, err := v.KeyID()
	require.NoError(t, err)
	predicate, err := json.Marshal(map[string]any{"name": "build", "attestations": []any{
		map[string]any{"type": commandrun.SkeletonType, "attestation": json.RawMessage(mu.skeleton)}}})
	require.NoError(t, err)
	payload, err := json.Marshal(intoto.Statement{Type: intoto.StatementType, PredicateType: attestation.CollectionType, Predicate: predicate})
	require.NoError(t, err)
	var coll attestation.Collection
	if err := json.Unmarshal(predicate, &coll); err != nil {
		return crdOutcome{Rejected: "decode: " + err.Error()}
	}
	cvr := source.CollectionVerificationResult{
		Verifiers: []cryptoutil.Verifier{v},
		CollectionEnvelope: source.CollectionEnvelope{
			Collection: coll,
			Statement:  intoto.Statement{PredicateType: attestation.CollectionType},
		},
	}
	cvr.Envelope.Payload = payload
	p := policy.Policy{Expires: metav1.Time{Time: time.Now().Add(time.Hour)}, Steps: map[string]policy.Step{
		"build": {Name: "build", Functionaries: []policy.Functionary{{PublicKeyID: keyID}}, Attestations: []policy.Attestation{{Type: commandrun.Type}}}}}
	pass, results, verr := p.Verify(context.Background(),
		policy.WithVerifiedSource(&crdSource{cvr}), policy.WithSubjectDigests([]string{"sha256:abc"}), policy.WithMaterialManifests(mu.bodies))
	o := crdOutcome{Pass: pass}
	if verr != nil {
		o.Rejected = verr.Error()
	}
	for _, r := range results["build"].Rejected {
		o.Rejected += r.Reason.Error() + ";"
	}
	if len(results["build"].Passed) == 0 {
		return o
	}
	pc := results["build"].Passed[0]
	chain, cerr := pc.ChainCollection()
	hyd, herr := pc.HydratedCollection()
	require.Equal(t, fmt.Sprint(herr), fmt.Sprint(cerr), "%s: the chain reader refuses what hydration refuses", mu.name)
	require.NoError(t, cerr)
	require.Equal(t, crdFacts(hyd), crdFacts(chain), "%s: the chain reader reads what the hydrated collection holds", mu.name)
	o.Facts = crdFacts(chain)
	o.Types = fmt.Sprintf("chain=%T hydrated=%T", chain.Attestations[0].Attestation, hyd.Attestations[0].Attestation)

	bound := map[string]bool{}
	addErr := addProducedDigests(bound, pc, manifestIndex{}, nil)
	bindings := appendCollectionBindings(nil, map[string]struct{}{}, map[string]struct{}{"sha256:abc": {}}, "build", pc, manifestIndex{})
	o.Facts += fmt.Sprintf("\nrequireArtifactBinding=%v addProducedDigests=%v/%d bindings=%d observations=%d",
		requireArtifactBinding("sha256:"+strings.Repeat("0", 64), results, nil, manifestIndex{}, nil), addErr, len(bound), len(bindings),
		len(passedCollectionObservations(pc, nil, nil)))
	return o
}

type crdSource struct {
	cvr source.CollectionVerificationResult
}

func (s *crdSource) Search(context.Context, string, []string, []string) ([]source.CollectionVerificationResult, error) {
	return []source.CollectionVerificationResult{s.cvr}, nil
}
func (s *crdSource) SearchByPredicateType(context.Context, []string, []string) ([]source.StatementEnvelope, error) {
	return nil, nil
}

// TestChainReadersRealDecoderChild runs the matrix under the switch the environment set.
func TestChainReadersRealDecoderChild(t *testing.T) {
	if os.Getenv(crdChild) == "" {
		t.Skip("run by TestChainReadersMatchHydrationWithTheRealDecoder")
	}
	out := map[string]crdOutcome{}
	for _, mu := range crdMutations() {
		out[mu.name] = crdRun(t, mu)
	}
	b, err := json.Marshal(out)
	require.NoError(t, err)
	fmt.Println(crdMarker + string(b))
}

func crdChildRun(t *testing.T, on bool) map[string]crdOutcome {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestChainReadersRealDecoderChild$", "-test.count=1")
	sw := "CILOCK_PAGEFAULT_INPUT="
	if on {
		sw += "1"
	}
	cmd.Env = append(os.Environ(), crdChild+"=1", sw)
	raw, err := cmd.CombinedOutput()
	require.NoError(t, err, string(raw))
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, crdMarker) {
			var got map[string]crdOutcome
			require.NoError(t, json.Unmarshal([]byte(strings.TrimPrefix(line, crdMarker)), &got))
			return got
		}
	}
	t.Fatalf("no outcome from child (on=%v):\n%s", on, raw)
	return nil
}

func TestChainReadersMatchHydrationWithTheRealDecoder(t *testing.T) {
	off, on := crdChildRun(t, false), crdChildRun(t, true)
	require.Len(t, off, len(crdMutations()))
	passed := 0
	for name, want := range off {
		wantRest, onRest := want, on[name]
		wantRest.Types, onRest.Types = "", ""
		require.Equal(t, wantRest, onRest, "%s: the chain readers differ with the switch on", name)
		if want.Pass {
			// The real decoder: with the switch off the chain reader returns the
			// hydrated typed run, exactly what HydratedCollection returns; with it
			// on, the signed skeleton, while HydratedCollection resolves it to the lazy
			// view.
			require.Equal(t, "chain=*commandrun.CommandRun hydrated=*commandrun.CommandRun", want.Types, "%s: switch off, ChainCollection hydrates", name)
			require.Equal(t, "chain=*commandrun.SkeletonDecoder hydrated=*commandrun.tracedView", on[name].Types, "%s: switch on, ChainCollection reads the signed skeleton", name)
		}
		if want.Pass {
			passed++
			require.NotEmpty(t, want.Facts, name)
			continue
		}
		require.NotEmpty(t, want.Rejected, "%s: neither passed nor refused", name)
	}
	require.Equal(t, 2, passed, "the honest and the shadow trace pass the gate; every mutated companion or skeleton is refused before a chain reader runs")
	for _, name := range []string{"missing companion", "corrupt companion", "companion of another run", "truncated companion", "forged skeleton"} {
		require.False(t, off[name].Pass, name)
	}
}
