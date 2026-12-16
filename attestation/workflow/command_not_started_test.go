// jade:ring local

package workflow

import (
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

// notStartedSigner counts how many times anything asked it to sign.
type notStartedSigner struct {
	cryptoutil.Signer
	signs *int
}

func (c notStartedSigner) Sign(r io.Reader) ([]byte, error) {
	*c.signs++
	return c.Signer.Sign(r)
}

// An attestor that reports the command never started stops the run before any signing, even under
// RunWithIgnoreErrors, the one option that otherwise signs a partial collection: a step that never
// ran has nothing to attest. Any other failure under that option still signs and is named in
// failedattestors, as before.
func TestRunRefusesToSignWhenTheCommandNeverStarted(t *testing.T) {
	notStarted := func() error { return fmt.Errorf("tracing could not start: %w", attestation.ErrCommandNotStarted) }
	signs := 0
	signer := notStartedSigner{Signer: sizeTestSigner(t), signs: &signs}
	results, err := RunWithExports("never", RunWithSigners(signer), RunWithIgnoreErrors(true), RunWithAttestors([]attestation.Attestor{
		&failingAttestor{name: "ok"},
		&failingAttestor{name: "command-run", fail: notStarted},
	}))
	require.Error(t, err)
	require.True(t, errors.Is(err, attestation.ErrCommandNotStarted), "the refusal keeps the sentinel: %v", err)
	require.Empty(t, results, "nothing is returned to be written")
	require.Zero(t, signs, "no signer call for a command that never started")

	// The insecure (unsigned) path refuses as well.
	results, err = RunWithExports("never", RunWithInsecure(true), RunWithIgnoreErrors(true), RunWithAttestors([]attestation.Attestor{
		&failingAttestor{name: "command-run", fail: notStarted},
	}))
	require.Error(t, err)
	require.Empty(t, results)

	// Any other failure is unchanged: under the option the collection is signed and records it.
	signs = 0
	results, err = RunWithExports("other", RunWithSigners(signer), RunWithIgnoreErrors(true), RunWithAttestors([]attestation.Attestor{
		&failingAttestor{name: "ok"},
		&failingAttestor{name: "odd", fail: func() error { return errors.New("it failed some other way") }},
	}))
	require.False(t, errors.Is(err, attestation.ErrCommandNotStarted), "%v", err)
	require.NotEmpty(t, results)
	require.NotZero(t, signs, "another attestor failure still signs under RunWithIgnoreErrors, as before")
}
