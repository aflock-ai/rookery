//go:build linux

package nodetpm

import (
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// DefaultDevice is the kernel resource manager (group tss).
const DefaultDevice = "/dev/tpmrm0"

// OpenDevice opens a TPM character device.
func OpenDevice(path string) (transport.TPMCloser, error) {
	return linuxtpm.Open(path)
}
