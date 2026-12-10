// jade:ring local

package sessionupload

import (
	"encoding/hex"
	"testing"
)

// TestLeafIsTheSaltedRecordHash pins Leaf to a vector computed outside Go:
// printf 'salt-0123456789abcdef0123456789a\0{"a":1}' | shasum -a 256.
func TestLeafIsTheSaltedRecordHash(t *testing.T) {
	got := Leaf([]byte("salt-0123456789abcdef0123456789a"), []byte(`{"a":1}`))
	if want := "c81f72d2dafbc3d0ca70809bbf8bac5af0766659a31f87dd35d7f9811cc34dcb"; hex.EncodeToString(got[:]) != want {
		t.Fatalf("Leaf = %x, want %s", got, want)
	}
}
