// jade:ring local

//go:build !linux && !windows

package nodetpm

import (
	"errors"
	"testing"
)

// Off Linux, OpenDevice refuses every path with its package error and never a
// device. The error is a variable, not a literal in the return: with a literal,
// staticcheck proved every caller's `if err != nil` always true (SA4023) and
// failed darwin lint on cli/node.go (#13935).
func TestOpenDeviceOffLinuxRefusesWithItsPackageError(t *testing.T) {
	for _, path := range []string{"", "/dev/tpmrm0", "/dev/tpm0", "relative"} {
		tpm, err := OpenDevice(path)
		if tpm != nil || !errors.Is(err, errNoDevice) {
			t.Fatalf("OpenDevice(%q) = %v, %v; want nil and errNoDevice", path, tpm, err)
		}
	}
}
