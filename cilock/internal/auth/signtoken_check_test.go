// jade:ring local

package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// CheckSignToken asks the platform whether this session may sign, without
// minting anything (#25015). It must call the check route with GET and the
// session bearer, never the minting POST.
func TestCheckSignTokenAsksTheCheckRoute(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/oauth/sign-token/check" {
			t.Errorf("doctor must ask the read-only check, got %s %s", r.Method, r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer session-token" {
			t.Errorf("authorization = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"can_sign":true,"email":"a@example.com","assurance_level":"aal2"}`))
	}))
	defer server.Close()

	got, err := CheckSignToken(server.URL, "session-token")
	if err != nil {
		t.Fatalf("CheckSignToken: %v", err)
	}
	if got.Email != "a@example.com" || got.AssuranceLevel != "aal2" {
		t.Errorf("result = %+v", got)
	}
}

// A refusal is the platform's remediation, step-up URL included, and matches
// ErrSignTokenRefused, exactly as the exchange reports it.
func TestCheckSignTokenRefusalCarriesTheStepUpURL(t *testing.T) {
	const stepUpPath = "/self-service/login/browser?aal=aal2&refresh=true"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"aal2_required","remediation":"signing requires a passkey session (AAL2).","step_up_url":"` + stepUpPath + `"}`))
	}))
	defer server.Close()

	_, err := CheckSignToken(server.URL, "session-token")
	if !errors.Is(err, ErrSignTokenRefused) {
		t.Fatalf("a policy refusal must match ErrSignTokenRefused: %v", err)
	}
	if !strings.Contains(err.Error(), server.URL+stepUpPath) {
		t.Errorf("the step-up URL must reach the human: %q", err)
	}
}

// Anything that is neither a yes nor a policy refusal is an error that is NOT
// a refusal: the caller cannot tell whether the session may sign.
func TestCheckSignTokenUnreadableAnswersAreErrors(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"an older platform without the route": http.NotFound,
		"a server error": func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		},
		"a 200 that does not say yes": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"can_sign":false}`))
		},
		"a 200 that is not JSON": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`<html>`))
		},
		"a yes that names no signer or level": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"can_sign":true}`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(handler)
			defer server.Close()
			_, err := CheckSignToken(server.URL, "session-token")
			if err == nil {
				t.Fatal("an unreadable answer must be an error, never a yes")
			}
			if errors.Is(err, ErrSignTokenRefused) {
				t.Errorf("an unreadable answer is not a policy refusal: %v", err)
			}
		})
	}
}

// A gate that refuses in plain text (a missing sign scope) is still the
// platform saying no: it is a refusal carrying the platform's reason.
func TestCheckSignTokenPlainTextForbiddenIsARefusal(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "credential is missing the 'sign' scope", http.StatusForbidden)
	}))
	defer server.Close()

	_, err := CheckSignToken(server.URL, "session-token")
	if !errors.Is(err, ErrSignTokenRefused) {
		t.Fatalf("a plain-text 403 from the check is a refusal: %v", err)
	}
	if !strings.Contains(err.Error(), "missing the 'sign' scope") {
		t.Errorf("the platform's reason must reach the human: %q", err)
	}
}
