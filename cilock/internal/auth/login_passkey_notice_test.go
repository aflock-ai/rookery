// jade:ring local

package auth

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// The /auth/cli page forwards the platform's AAL2 notice code to the loopback
// callback (#11398). The field is unsigned, so cilock honours exactly the one
// code and nothing else: no near miss, no other level, nothing a local process
// could use to put text in the terminal.
func TestLoginCallbackFlagsOnlyTheExactPasskeyNoticeCode(t *testing.T) {
	for _, tc := range []struct {
		name  string
		field []string // the aal2_notice values posted (none = field absent)
		want  bool
	}{
		{"the platform's code", []string{loginAAL2NoticeCode}, true},
		{"absent", nil, false},
		{"empty", []string{""}, false},
		{"another code", []string{"AAL2_REQUIRED"}, false},
		{"a level, not a code", []string{"aal1"}, false},
		{"lower case", []string{strings.ToLower(loginAAL2NoticeCode)}, false},
		{"trailing space", []string{loginAAL2NoticeCode + " "}, false},
		{"trailing newline", []string{loginAAL2NoticeCode + "\n"}, false},
		{"escape sequence prefix", []string{"\x1b[31m" + loginAAL2NoticeCode}, false},
		{"an escape sequence alone", []string{"\x1b]0;pwned\x07"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, resultCh := newLoginHandler(t, testCeremonyState)
			form := url.Values{"token": {"a.genuine.token"}, "state": {testCeremonyState}, "tenant": {"acme"}}
			if tc.field != nil {
				form["aal2_notice"] = tc.field
			}
			req := httptest.NewRequest(http.MethodPost, "/callback", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rec := httptest.NewRecorder()
			h(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d, want 200", rec.Code)
			}
			got := <-resultCh
			if got.LoginPasskeyNotice != tc.want {
				t.Errorf("LoginPasskeyNotice = %v, want %v", got.LoginPasskeyNotice, tc.want)
			}
			if got.Token != "a.genuine.token" || got.TenantName != "acme" {
				t.Errorf("the notice field changed the credential: %+v", got)
			}
		})
	}
}

// The notice describes one sign-in, so it is never written to the store, where
// a later `cilock run` would read it back as a fact about a different session.
func TestLoginPasskeyNoticeIsNeverStored(t *testing.T) {
	b, err := json.Marshal(Credential{Token: "t", LoginPasskeyNotice: true})
	if err != nil {
		t.Fatal(err)
	}
	if s := strings.ToLower(string(b)); strings.Contains(s, "passkey") || strings.Contains(s, "notice") {
		t.Fatalf("the stored credential carries the notice: %s", b)
	}
}
