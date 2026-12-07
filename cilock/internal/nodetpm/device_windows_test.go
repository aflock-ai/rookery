// jade:ring local

//go:build windows

package nodetpm

import (
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2/transport/windowstpm"
	"github.com/google/go-tpm/tpmutil/tbs"
)

// A hosted Windows runner has no TPM, so on it OpenDevice must say so with
// ErrNoTPM (a node then stays a software-key node, capped); a host with one
// must open it and answer a real command through TBS. Either answer is a pass;
// a third kind of failure is not, because it would hide a TPM the node could
// have used.
func TestOpenDeviceOnWindowsIsATPMOrNamedAbsent(t *testing.T) {
	tpm, err := OpenDevice(DefaultDevice)
	if err != nil {
		if !errors.Is(err, ErrNoTPM) {
			t.Fatalf("OpenDevice: %v; want a TPM or an error wrapping ErrNoTPM", err)
		}
		t.Logf("no TPM on this host (the node would be a software-key node): %v", err)
		return
	}
	defer func() { _ = tpm.Close() }()
	curves, err := ECCCurves(tpm)
	if err != nil || len(curves) == 0 {
		t.Fatalf("TBS opened but GetCapability(ECC curves) = %v, %v", curves, err)
	}
	t.Logf("TBS TPM present, curves %v", curves)
}

// TBS reports an absent TPM, a stopped service and a 1.2 TPM in three ways;
// each is ErrNoTPM, and any other failure is not.
func TestNoTPMClassifiesTBSErrors(t *testing.T) {
	for _, e := range []error{tbs.ErrTPMNotFound, tbs.ErrServiceDisabled, tbs.ErrServiceNotRunning, windowstpm.ErrNotTPM20} {
		if got := noTPM(e); !errors.Is(got, ErrNoTPM) || !errors.Is(got, e) {
			t.Errorf("noTPM(%v) = %v; want ErrNoTPM wrapping the cause", e, got)
		}
	}
	for _, e := range []error{tbs.ErrAccessDenied, tbs.ErrIOError} {
		if got := noTPM(e); errors.Is(got, ErrNoTPM) {
			t.Errorf("noTPM(%v) = %v; a present TPM we cannot use must not read as absent", e, got)
		}
	}
}
