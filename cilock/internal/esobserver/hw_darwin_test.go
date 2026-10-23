//go:build darwin && es_hw

package esobserver

import (
	"io"
	"os"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// The real observer on real hardware: a Mac listed in the ES development
// profile, macOS 27 or later. CILOCK_ESOBS is the built observer, inside its
// bundle (macos/cilock-esobs in the judge repository). Run with
//
//	CILOCK_ESOBS=…/cilock-esobs.app/Contents/MacOS/cilock-esobs go test -tags es_hw -run Hardware ./internal/esobserver
func TestHardwareObserver(t *testing.T) {
	obs := os.Getenv("CILOCK_ESOBS")
	if obs == "" {
		t.Fatal("set CILOCK_ESOBS to the built observer")
	}
	for _, tc := range []struct {
		name string
		argv []string
		pass bool
	}{
		{"plain", []string{"/usr/bin/true"}, true},
		{"setuid image", []string{"/bin/ps", "-p", "1"}, false}, // setuid root
		{"setgid image", []string{"/usr/bin/write"}, false},     // setgid tty
	} {
		t.Run(tc.name, func(t *testing.T) {
			o, err := Run(obs, tc.argv, nil, io.Discard, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			rep := o.Report
			if len(o.CDHash) != 40 {
				t.Fatalf("cdhash %q, want the one read from the running observer", o.CDHash)
			}
			// Only a development build exists: the Developer ID requirement must
			// refuse it, so its statement names development.
			if o.Signing != nodeevidence.ObserverSigningDevelopment {
				t.Fatalf("signing %q, want development, the requirement this build satisfies", o.Signing)
			}
			f := rep.Failures()
			t.Logf("status %s, events %+v, dropped %d, changes %d, failures %q", rep.Status, rep.Events, rep.Dropped, rep.PrivilegeChanges, f)
			if (len(f) == 0) != tc.pass {
				t.Fatalf("pass %t, want %t: %q", len(f) == 0, tc.pass, f)
			}
			if !tc.pass && (rep.Status != StatusObserved || rep.PrivilegeChanges == 0) {
				t.Fatalf("want an observed privilege change, got %+v", rep)
			}
		})
	}
}
