// jade:ring local

package policy

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// The artifactsFrom sibling of #12402. Collection.Materials() and Artifacts()
// merge every Materialer (Producer) attestor of a collection into one map in
// which the last attestor wins a path. Two attestors of one collection that
// report one path with different digests were reduced to whichever came last,
// so a dirty read (or a swapped product) could hide behind a clean one.

const (
	conflictMaterialType = "https://aflock.ai/attestations/material/v0.3"
	conflictProductType  = "https://aflock.ai/attestations/product/v0.3"
)

func conflictMaterial(m map[string]cryptoutil.DigestSet) *inlineFakeAttestor {
	return &inlineFakeAttestor{typ: conflictMaterialType, materials: m, inlinePresent: true}
}

func conflictProduct(p map[string]cryptoutil.DigestSet) *inlineFakeAttestor {
	out := make(map[string]attestation.Product, len(p))
	for k, v := range p {
		out[k] = attestation.Product{Digest: v}
	}
	return &inlineFakeAttestor{typ: conflictProductType, products: out}
}

func conflictVerify(down []attestation.Attestor, up []attestation.Attestor) error {
	step := Step{Name: "build", ArtifactsFrom: []string{"source"}}
	results := map[string]StepResult{"source": {Step: "source", Passed: []PassedCollection{{Collection: inlineCollection("source", up...)}}}}
	return verifyCollectionArtifacts(context.Background(), &verifyOptions{}, step, PassedCollection{Collection: inlineCollection("build", down...)}, results)
}

func TestVerifyCollectionArtifacts_ConflictingAttestorsCannotShadow(t *testing.T) {
	good, bad := digest("aa"), digest("bb")
	lib := func(d cryptoutil.DigestSet) map[string]cryptoutil.DigestSet {
		return map[string]cryptoutil.DigestSet{"libshared.so": d}
	}

	t.Run("downstream read bad then good is refused", func(t *testing.T) {
		err := conflictVerify(
			[]attestation.Attestor{conflictMaterial(lib(bad)), conflictMaterial(lib(good))},
			[]attestation.Attestor{conflictProduct(lib(good))})
		require.Error(t, err, "a dirty material must not hide behind a later clean one")
		var artErr ErrVerifyArtifactsFailed
		require.ErrorAs(t, err, &artErr)
		assert.Contains(t, err.Error(), "libshared.so")
		assert.Contains(t, err.Error(), "different digests")
	})
	t.Run("downstream read good then bad is refused", func(t *testing.T) {
		err := conflictVerify(
			[]attestation.Attestor{conflictMaterial(lib(good)), conflictMaterial(lib(bad))},
			[]attestation.Attestor{conflictProduct(lib(good))})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "different digests")
	})
	t.Run("upstream products good then bad are refused", func(t *testing.T) {
		err := conflictVerify(
			[]attestation.Attestor{conflictMaterial(lib(bad))},
			[]attestation.Attestor{conflictProduct(lib(good)), conflictProduct(lib(bad))})
		require.Error(t, err, "a swapped product must not hide behind a clean one in the same collection")
		assert.Contains(t, err.Error(), "different digests")
	})

	t.Run("two materials agreeing pass", func(t *testing.T) {
		err := conflictVerify(
			[]attestation.Attestor{conflictMaterial(lib(good)), conflictMaterial(lib(good))},
			[]attestation.Attestor{conflictProduct(lib(good))})
		require.NoError(t, err)
	})
	t.Run("an upstream that rewrites its own material passes on the product", func(t *testing.T) {
		// Artifacts() lets a product override a material of the same path:
		// that is a step modifying a file, not two attestors disagreeing.
		err := conflictVerify(
			[]attestation.Attestor{conflictMaterial(lib(good))},
			[]attestation.Attestor{conflictMaterial(lib(bad)), conflictProduct(lib(good))})
		require.NoError(t, err)
	})
	t.Run("a mismatch with one attestor each is still a mismatch", func(t *testing.T) {
		err := conflictVerify(
			[]attestation.Attestor{conflictMaterial(lib(bad))},
			[]attestation.Attestor{conflictProduct(lib(good))})
		require.Error(t, err)
	})
}
