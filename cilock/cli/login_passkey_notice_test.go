// jade:ring local

package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// A password-only sign-in is told, in the terminal where it finishes, that
// v5.0.0 will require a passkey (#11398). Warning only: the output still
// reports the login and the next step.
func TestPrintLoginResultWarnsAPasswordOnlyLoginAboutV5(t *testing.T) {
	var out bytes.Buffer
	printLoginResult(&out, "https://platform.example.com", "", &auth.Credential{
		AuthMode: auth.AuthModeBrowser, TenantID: "t-1", TenantName: "acme", ProductID: "p-1", LoginPasskeyNotice: true,
	})
	got := out.String()
	for _, want := range []string{"v5.0.0", "passkey", "Settings → Security"} {
		if !strings.Contains(got, want) {
			t.Errorf("login output is missing %q:\n%s", want, got)
		}
	}
	login, warn, tenant := strings.Index(got, "✓ logged in"), strings.Index(got, "v5.0.0"), strings.Index(got, "tenant:")
	if login != 0 || warn < login || warn > tenant {
		t.Errorf("want the login line, then the warning, then the tenant:\n%s", got)
	}
	if !strings.Contains(got, auth.FirstRunCommand) {
		t.Errorf("the warning displaced the next step:\n%s", got)
	}
}

// No notice, no warning, whatever the other credential fields are; and a
// workflow identity, which has no browser session, never prints one.
func TestPrintLoginResultWarnsOnlyWhenTheNoticeIsSet(t *testing.T) {
	for name, cred := range map[string]*auth.Credential{
		"browser":           {AuthMode: auth.AuthModeBrowser, TenantID: "t-1", ProductID: "p-1"},
		"token":             {AuthMode: auth.AuthModeToken, TenantID: "t-1"},
		"workflow identity": {AuthMode: auth.AuthModeWorkflowOIDC, TenantID: "t-1", LoginPasskeyNotice: true},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			printLoginResult(&out, "https://platform.example.com", "", cred)
			if got := out.String(); strings.Contains(got, "v5.0.0") || strings.Contains(strings.ToLower(got), "passkey") {
				t.Errorf("unexpected passkey warning:\n%s", got)
			}
		})
	}
}
