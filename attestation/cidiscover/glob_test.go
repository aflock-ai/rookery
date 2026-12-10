// jade:ring local

package cidiscover

import (
	"strings"
	"testing"
)

// globChars are the characters the certificate matcher gives a meaning
// (policy/certglob_literal_test.go derives the set from the matcher itself; ] and
// } are literal outside a class or alternation, so they are not here).
var globChars = []string{"*", "?", "[", "{", "\\"}

// A workflow file name is interpolated into the CI signer's certificate
// pattern, where a glob character means something else: ci[12].yml would admit
// ci1.yml and ci2.yml. Each documented glob character, in the file name, in
// the repository, and in the trust domain or tenant id, must keep the value
// from naming a signer.
func TestNoGlobCharacterReachesASignerPattern(t *testing.T) {
	for _, c := range globChars {
		name := ".github/workflows/ci" + c + "1.yml"
		rep, err := Discover(writeFixture(t, map[string]string{
			name: "name: ci\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: go test ./...\n",
		}), Options{})
		if err != nil {
			continue // a name the reader itself refuses is not a risk
		}
		d, err := rep.Draft(testDraftOptions)
		if err != nil {
			t.Fatalf("%q: %v", c, err)
		}
		for n, st := range d.Policy.Steps {
			for _, f := range st.Functionaries {
				for _, u := range f.CertConstraint.URIs {
					if strings.Contains(u, "workflows/ci"+c) {
						t.Errorf("%q: step %s admits a signer pattern built from the file name: %s", c, n, u)
					}
				}
			}
		}
	}
	// A glob character in the platform-supplied values is refused outright.
	for _, c := range globChars {
		rep, err := Discover(writeFixture(t, fixtures["actions"]), Options{})
		if err != nil {
			t.Fatal(err)
		}
		for name, o := range map[string]DraftOptions{
			"trust domain": {Repo: testDraftOptions.Repo, TrustDomain: "judge" + c + ".example", TenantID: testDraftOptions.TenantID},
			"tenant id":    {Repo: testDraftOptions.Repo, TrustDomain: testDraftOptions.TrustDomain, TenantID: "0b1f" + c},
		} {
			if _, err := rep.Draft(o); err == nil {
				t.Errorf("a %s containing %q was accepted", name, c)
			}
		}
	}
	// And the repository: ParseRepo already refuses these; the signer path must
	// too, in case a RepoRef is built without it.
	rep, err := Discover(writeFixture(t, fixtures["actions"]), Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range globChars {
		o := testDraftOptions
		o.Repo = RepoRef{Host: "github.com", Path: "acme/wid" + c + "get"}
		d, err := rep.Draft(o)
		if err != nil {
			continue
		}
		for n, st := range d.Policy.Steps {
			for _, f := range st.Functionaries {
				for _, u := range f.CertConstraint.URIs {
					if strings.Contains(u, "wid"+c+"get") {
						t.Errorf("%q: step %s admits a signer pattern built from the repository: %s", c, n, u)
					}
				}
			}
		}
	}
}
