//go:build !linux

package nodetpm

import (
	"errors"

	"github.com/google/go-tpm/tpm2/transport"
)

// OpenDevice is Linux only in v5.0.
func OpenDevice(string) (transport.TPMCloser, error) {
	return nil, errors.New("nodetpm: TPM device access is supported on Linux only")
}
