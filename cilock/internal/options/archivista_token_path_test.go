// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package options

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// --archivista-token-path hands cilock the Archivista bearer in a file, so
// automation that holds a platform API credential (an upload-only token that
// `cilock login --token` rightly refuses as a session) no longer has to put it
// on the command line, where any process on the host reads it from argv.

func writeToken(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

// authSeen starts a server that records the Authorization header of the one
// request the client makes, and returns options pointed at it.
func authSeen(t *testing.T, argv ...string) (*ArchivistaOptions, *string) {
	t.Helper()
	var seen string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get("Authorization")
		http.Error(w, "nope", http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	o := archivistaOptionsFromFlags(t, argv...)
	o.Enable = true
	o.Url = srv.URL
	return o, &seen
}

func TestArchivistaTokenPath_SendsTheFileAsBearer(t *testing.T) {
	o, seen := authSeen(t, "--archivista-token-path", writeToken(t, "  api-credential-123\n"))
	c, err := o.Client()
	require.NoError(t, err)
	_, _ = c.DownloadRaw(context.Background(), "abc")
	require.Equal(t, "Bearer api-credential-123", *seen)
	require.True(t, o.hasExplicitAuthorization(),
		"a token file is an explicit credential: no stored session or agent bearer may be added beside it")
}

// Two explicit credentials are ambiguous. Neither silently wins.
func TestArchivistaTokenPath_RefusesASecondAuthorizationHeader(t *testing.T) {
	o, _ := authSeen(t, "--archivista-token-path", writeToken(t, "a"),
		"--archivista-headers", "authorization: Bearer b")
	_, err := o.Client()
	require.ErrorContains(t, err, "--archivista-token-path")
}

// The file is untrusted input that becomes an HTTP header value. Anything that
// is not one printable token fails closed instead of being sent or trimmed into
// something else.
func TestArchivistaTokenPath_RefusesWhatIsNotOneToken(t *testing.T) {
	cases := map[string]string{
		"empty":              "",
		"whitespace only":    " \n\t ",
		"header injection":   "s3cr3t\r\nX-Injected: 1",
		"embedded newline":   "s3cr3t\nmore",
		"embedded space":     "Bearer s3cr3t",
		"nul byte":           "s3cr3t\x00",
		"del byte":           "s3cr3t\x7f",
		"non-ascii":          "s3cr3tó",
		"larger than a JWT ": strings.Repeat("a", maxArchivistaTokenBytes+1),
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			o, seen := authSeen(t, "--archivista-token-path", writeToken(t, content))
			_, err := o.Client()
			require.Error(t, err)
			require.Empty(t, *seen, "nothing may be sent")
			require.NotContains(t, err.Error(), "s3cr3t", "the error must not echo the credential")
		})
	}
}

func TestArchivistaTokenPath_UnreadableFileFailsClosed(t *testing.T) {
	for name, p := range map[string]string{
		"missing":   filepath.Join(t.TempDir(), "absent"),
		"directory": t.TempDir(),
	} {
		t.Run(name, func(t *testing.T) {
			o, _ := authSeen(t, "--archivista-token-path", p)
			_, err := o.Client()
			require.Error(t, err)
		})
	}
}

func TestArchivistaTokenPath_UnsetChangesNothing(t *testing.T) {
	o, seen := authSeen(t)
	c, err := o.Client()
	require.NoError(t, err)
	_, _ = c.DownloadRaw(context.Background(), "abc")
	require.Empty(t, *seen)
	require.False(t, o.hasExplicitAuthorization())
}
