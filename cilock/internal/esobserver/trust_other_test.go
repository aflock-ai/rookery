// jade:ring local

//go:build !darwin

package esobserver

import (
	"errors"
	"testing"
)

func TestVerifyObserverRefusesOffDarwin(t *testing.T) {
	if _, err := VerifyObserver(1); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("VerifyObserver off darwin: %v, want ErrUnsupported", err)
	}
}
