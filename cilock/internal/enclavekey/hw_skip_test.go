// jade:ring local

//go:build !enclave_hw

package enclavekey

import "testing"

// The hardware suite (hw_darwin_test.go) needs a build tag, so without one it
// would report nothing, which reads as passing. This says why it did not run.
func TestHardwareSuiteSkipped(t *testing.T) {
	t.Skip("real hardware: needs -tags enclave_hw on a Mac with the signed cilock-enclave.app; " +
		"CI has no signed helper and no Secure Enclave access (judge docs/design/planned/macos-alps2-es-appattest.md section 6)")
}
