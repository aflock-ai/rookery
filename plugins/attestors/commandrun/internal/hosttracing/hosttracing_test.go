// jade:ring local
package hosttracing

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsInitialUIDMap(t *testing.T) {
	cases := map[string]struct {
		in      string
		initial bool
		err     bool
	}{
		"initial namespace":           {in: "         0          0 4294967295\n", initial: true},
		"sysbox-style remap":          {in: "         0     165536      65536\n"},
		"rootless single uid":         {in: "         0       1000          1\n"},
		"two ranges":                  {in: "0 0 1000\n1000 2000 1\n"},
		"identity map plus a range":   {in: "0 0 4294967295\n0 0 1\n"},
		"empty (unreadable as proof)": {in: "", err: true},
		"malformed":                   {in: "0 0\n", err: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := isInitialUIDMap(strings.NewReader(tc.in))
			if tc.err {
				if err == nil {
					t.Fatalf("want an error, got initial=%v", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.initial {
				t.Fatalf("initial = %v, want %v", got, tc.initial)
			}
		})
	}
}

// Isolated fails toward "not isolated": the initial namespace, an unreadable
// or malformed uid_map, and a near-miss of the operator's value all refuse.
func TestIsolatedFailsTowardNotIsolated(t *testing.T) {
	write := func(t *testing.T, content string) string {
		p := filepath.Join(t.TempDir(), "uid_map")
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := map[string]struct {
		uidMap string // "" means the file is missing
		env    string
		want   bool
	}{
		"initial namespace":                   {uidMap: "0 0 4294967295\n"},
		"missing uid_map":                     {},
		"malformed uid_map":                   {uidMap: "garbage\n"},
		"near-miss operator value":            {uidMap: "0 0 4294967295\n", env: "Dedicated"},
		"user namespace":                      {uidMap: "0 165536 65536\n", want: true},
		"dedicated host declared":             {uidMap: "0 0 4294967295\n", env: EnvDedicatedHostValue, want: true},
		"dedicated host declared, no uid_map": {env: EnvDedicatedHostValue, want: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			prev := uidMapPath
			t.Cleanup(func() { uidMapPath = prev })
			uidMapPath = filepath.Join(t.TempDir(), "absent")
			if tc.uidMap != "" {
				uidMapPath = write(t, tc.uidMap)
			}
			t.Setenv(EnvDedicatedHost, tc.env)
			got, why := Isolated()
			if got != tc.want {
				t.Fatalf("Isolated() = %v (%s), want %v", got, why, tc.want)
			}
			if why == "" {
				t.Fatal("Isolated() must say why")
			}
		})
	}
}
