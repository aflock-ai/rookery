// jade:ring local

package etw

import "testing"

// A workspace at the root of a drive holds every path on it: C:\ is a root, not an empty name
// (review round 1 of the core).
func TestPathInsideAtTheRootOfADrive(t *testing.T) {
	for _, tc := range []struct {
		dir, p string
		want   bool
	}{
		{`C:\`, `C:\keys\signer.pem`, true},
		{`C:\`, `c:/keys/signer.pem`, true},
		{`C:\`, `C:\`, true},
		{`C:\`, `D:\keys\signer.pem`, false},
		{`C:\`, `C:keys\signer.pem`, false}, // drive-relative: not under the root
		{`C:`, `C:\keys\signer.pem`, false}, // the drive's current directory, not a root
		{`C:\work`, `C:\work\key.pem`, true},
		{`C:\work`, `C:\workspace\key.pem`, false},
		{`C:\work\`, `C:\work\key.pem`, true},
		{`\\?\C:\`, `C:\keys\signer.pem`, true},
	} {
		if got := PathInside(tc.dir, tc.p); got != tc.want {
			t.Errorf("PathInside(%q, %q) = %v, want %v", tc.dir, tc.p, got, tc.want)
		}
	}
}
