// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package options

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aflock-ai/rookery/attestation/log"

	_ "github.com/aflock-ai/rookery/plugins/signers/fulcio"
)

// levelLogger records each line with the level it was logged at.
type levelLogger struct {
	mu    sync.Mutex
	lines map[string][]string
}

func (l *levelLogger) add(level, format string, args ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines[level] = append(l.lines[level], fmt.Sprintf(format, args...))
}
func (l *levelLogger) Errorf(f string, a ...interface{}) { l.add("error", f, a...) }
func (l *levelLogger) Error(a ...interface{})            { l.add("error", "%s", fmt.Sprint(a...)) }
func (l *levelLogger) Warnf(f string, a ...interface{})  { l.add("warn", f, a...) }
func (l *levelLogger) Warn(a ...interface{})             { l.add("warn", "%s", fmt.Sprint(a...)) }
func (l *levelLogger) Debugf(f string, a ...interface{}) { l.add("debug", f, a...) }
func (l *levelLogger) Debug(a ...interface{})            { l.add("debug", "%s", fmt.Sprint(a...)) }
func (l *levelLogger) Infof(f string, a ...interface{})  { l.add("info", f, a...) }
func (l *levelLogger) Info(a ...interface{})             { l.add("info", "%s", fmt.Sprint(a...)) }

func (l *levelLogger) at(level string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.lines[level], "\n")
}

// TestKeylessSignTokenRefusalIsAnError is #24906 repro B: a logged-in human
// whose tenant requires AAL2 got only "failed to load any signers" and "run
// `cilock login`"; the platform's actual answer (passkey step-up, with the URL)
// was logged at debug. A platform refusal is shown at error level; an
// unreachable platform stays quiet, as the fail-open path intends.
func TestKeylessSignTokenRefusalIsAnError(t *testing.T) {
	const stepUp = "/self-service/login/browser?aal=aal2&refresh=true"
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"aal2_required","remediation":"signing requires a passkey session (AAL2).","step_up_url":"` + stepUp + `"}`))
	}))
	t.Cleanup(refusing.Close)
	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close()

	cases := []struct {
		name      string
		platform  string
		wantError bool
	}{
		{"platform refusal is shown", refusing.URL, true},
		{"unreachable platform stays at debug", downURL, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := &levelLogger{lines: map[string][]string{}}
			log.SetLogger(logs)
			t.Cleanup(func() { log.SetLogger(log.SilentLogger{}) })

			cmd, _ := newRunCmd(t)
			if err := cmd.ParseFlags([]string{"--platform-url", tc.platform}); err != nil {
				t.Fatal(err)
			}
			// Fail open in both cases: no assurance, no refresher, nothing selected.
			a, refresh := applyKeylessFulcioToken(cmd, tc.platform, tc.platform+"/fulcio", "session-token")
			if a != nil || refresh != nil {
				t.Fatal("a failed exchange must leave keyless signing unselected")
			}
			if f := cmd.Flags().Lookup("signer-fulcio-token"); f != nil && f.Value.String() != "" {
				t.Fatal("a failed exchange must not set --signer-fulcio-token")
			}
			if w := logs.at("warn"); w != "" {
				t.Fatalf("nothing is logged at warn; got %q", w)
			}
			errs := logs.at("error")
			if !tc.wantError {
				if errs != "" {
					t.Fatalf("an unreachable platform must not log at error, got %q", errs)
				}
				if !strings.Contains(logs.at("debug"), "keyless sign-token exchange skipped") {
					t.Fatalf("an unreachable platform is still recorded at debug; debug=%q", logs.at("debug"))
				}
				return
			}
			if !strings.Contains(errs, "passkey session (AAL2)") || !strings.Contains(errs, tc.platform+stepUp) {
				t.Fatalf("the refusal and its step-up URL must be logged at error level; error=%q debug=%q", errs, logs.at("debug"))
			}
		})
	}
}

// #25123: a credential with no creator email gets a plain-text 422 from the
// exchange. Before, that went to debug and the human read only "failed to load
// any signers"; it is the platform's reason, so it is logged at error level.
func TestKeylessSignTokenMissingEmailIsAnError(t *testing.T) {
	const msg = "credential has no associated email identity"
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, msg, http.StatusUnprocessableEntity)
	}))
	t.Cleanup(refusing.Close)
	logs := &levelLogger{lines: map[string][]string{}}
	log.SetLogger(logs)
	t.Cleanup(func() { log.SetLogger(log.SilentLogger{}) })

	cmd, _ := newRunCmd(t)
	if err := cmd.ParseFlags([]string{"--platform-url", refusing.URL}); err != nil {
		t.Fatal(err)
	}
	if a, refresh := applyKeylessFulcioToken(cmd, refusing.URL, refusing.URL+"/fulcio", "session-token"); a != nil || refresh != nil {
		t.Fatal("a refused exchange must leave keyless signing unselected")
	}
	if errs := logs.at("error"); !strings.Contains(errs, msg) {
		t.Fatalf("the platform's reason must be logged at error level; error=%q debug=%q", errs, logs.at("debug"))
	}
}
