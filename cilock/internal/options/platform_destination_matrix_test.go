// jade:ring local
// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package options

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/spf13/cobra"
)

// The destination matrix behind the docs' "exact defaults" table (#12072): with
// a stored session for a self-hosted platform, which platform does each command
// target when --platform-url is omitted, given empty, given as --offline, or
// given a URL? `run` follows the active stored platform. `sign` and `verify` do
// not: omitted, they target the compiled default. Both empty forms disable the
// platform and must not reach the self-hosted stub at all.

type destinationCase struct {
	name string
	args func(selfHosted string) []string
	// want returns the PlatformURL after resolution for the named command.
	want func(cmd string, selfHosted string) string
	// quiet marks the cases that must send the self-hosted stub no request.
	quiet bool
}

func destinationCases() []destinationCase {
	return []destinationCase{
		{
			name: "omitted",
			args: func(string) []string { return nil },
			want: func(cmd, self string) string {
				if cmd == "run" {
					return auth.NormalizeURL(self)
				}
				return platformconfig.DefaultPlatformURL
			},
		},
		{
			name:  "explicit empty",
			args:  func(string) []string { return []string{"--platform-url", ""} },
			want:  func(string, string) string { return "" },
			quiet: true,
		},
		{
			name:  "offline",
			args:  func(string) []string { return []string{"--offline"} },
			want:  func(string, string) string { return "" },
			quiet: true,
		},
		{
			name: "custom host",
			args: func(self string) []string { return []string{"--platform-url", self} },
			want: func(_, self string) string { return self },
		},
	}
}

func TestPlatformDestinationMatrix_RunSignVerify(t *testing.T) {
	for _, cmdName := range []string{"run", "sign", "verify"} {
		for _, tc := range destinationCases() {
			t.Run(cmdName+"/"+tc.name, func(t *testing.T) {
				isolateCredentialStore(t)
				t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "")
				t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "")
				t.Setenv(platformconfig.PlatformURLEnv, "")

				var hits atomic.Int64
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					http.NotFound(w, r)
				}))
				defer srv.Close()
				if err := auth.Save(auth.Credential{
					PlatformURL: srv.URL,
					Token:       "self-hosted-session",
					AuthMode:    auth.AuthModeBrowser,
					ExpiresAt:   time.Now().Add(time.Hour),
				}); err != nil {
					t.Fatalf("seed the self-hosted session: %v", err)
				}

				var cmd *cobra.Command
				var got func() string
				switch cmdName {
				case "run":
					c, ro := newRunCmd(t)
					cmd, got = c, func() string { ro.ResolvePlatformDefaults(c); return ro.PlatformURL }
				case "sign":
					c, so := newSignCmd(t)
					cmd, got = c, func() string { so.ResolvePlatformDefaults(c); return so.PlatformURL }
				default:
					c, vo := newVerifyCmd(t)
					cmd, got = c, func() string {
						if err := vo.ResolvePlatformDefaults(c); err != nil {
							t.Fatalf("resolve: %v", err)
						}
						return vo.PlatformURL
					}
				}
				if err := cmd.ParseFlags(tc.args(srv.URL)); err != nil {
					t.Fatal(err)
				}
				if g, w := got(), tc.want(cmdName, srv.URL); g != w {
					t.Errorf("cilock %s (%s): platform = %q, want %q", cmdName, tc.name, g, w)
				}
				if tc.quiet && hits.Load() != 0 {
					t.Errorf("cilock %s (%s) disabled the platform but sent the self-hosted platform %d request(s)", cmdName, tc.name, hits.Load())
				}
				if tc.name == "omitted" && cmdName != "run" && hits.Load() != 0 {
					t.Errorf("cilock %s with no --platform-url must not follow the active self-hosted session, but it sent it %d request(s)", cmdName, hits.Load())
				}
			})
		}
	}
}
