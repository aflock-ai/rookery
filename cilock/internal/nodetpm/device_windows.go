//go:build windows

package nodetpm

import (
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/windowstpm"
	"github.com/google/go-tpm/tpmutil/tbs"
)

// DefaultDevice names TBS, the TPM Base Services resource manager. Windows has
// no device path: every process reaches the TPM through tbs.dll, and the
// service gives each context its own transient-object space, as /dev/tpmrm0
// does on Linux (docs/design/planned/windows-tpm-node-key.md).
const DefaultDevice = "tbs"

// ErrNoTPM: this host has no TPM 2.0 TBS can reach (none, TPM 1.2, or the
// service is off). The node is then a software-key node, never a TPM one.
var ErrNoTPM = errors.New("nodetpm: no TPM 2.0 is reachable through Windows TBS")

// OpenDevice opens a TBS context. path is ignored: TBS has one TPM and no
// device node, and the Linux default path an agent store records is not one.
func OpenDevice(string) (transport.TPMCloser, error) {
	t, err := windowstpm.Open()
	if err != nil {
		// windowstpm.Open returns its transport together with a context error.
		if t != nil {
			_ = t.Close()
		}
		return nil, noTPM(err)
	}
	return t, nil
}

// noTPM wraps the TBS errors that mean "no usable TPM 2.0 here" in ErrNoTPM.
// Access denied and I/O errors are not absence: a TPM is there and this
// process cannot use it, and saying "no TPM" would send the operator away
// from the real problem.
func noTPM(err error) error {
	switch {
	case errors.Is(err, tbs.ErrTPMNotFound), errors.Is(err, tbs.ErrServiceDisabled),
		errors.Is(err, tbs.ErrServiceNotRunning), errors.Is(err, windowstpm.ErrNotTPM20):
		return fmt.Errorf("%w: %w", ErrNoTPM, err)
	}
	return fmt.Errorf("open TBS: %w", err)
}
