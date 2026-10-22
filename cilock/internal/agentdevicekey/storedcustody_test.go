// jade:ring local

package agentdevicekey

import (
	"os"
	"path/filepath"
	"testing"
)

// StoredCustody reads only the custody field, so the opener can route a store
// written by any custody (this package's TPM key, internal/enclavekey's) to
// the backend that can open it, and fails on a missing or unreadable store.
func TestStoredCustodyNamesWhoeverWroteTheStore(t *testing.T) {
	dir := t.TempDir()
	if _, err := StoredCustody(dir); err == nil {
		t.Fatal("StoredCustody of an empty store: no error")
	}
	for _, c := range []string{"tpm", "secure_enclave"} {
		if err := os.WriteFile(filepath.Join(dir, FileName), []byte(`{"version":1,"custody":"`+c+`","key_data":"AA=="}`), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := StoredCustody(dir)
		if err != nil || got != c {
			t.Fatalf("StoredCustody = %q, %v; want %q", got, err, c)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(`not json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := StoredCustody(dir); err == nil {
		t.Fatal("StoredCustody of a corrupt store: no error")
	}
}
