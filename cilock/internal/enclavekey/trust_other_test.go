// jade:ring local

//go:build !darwin

package enclavekey

import (
	"errors"
	"testing"
)

func TestVerifyCodeSignatureRefusesOffDarwin(t *testing.T) {
	if err := VerifyHelper(1); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("VerifyHelper: %v, want ErrUnsupported", err)
	}
}
