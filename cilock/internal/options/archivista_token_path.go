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
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// archivistaTokenPathFlag reads the Archivista bearer from a file. It exists
// so automation holding a platform API credential has a way to hand it over
// that is not argv: `--archivista-headers "Authorization: Bearer …"` puts the
// credential in /proc/<pid>/cmdline, readable by every process on the host,
// and an environment variable would be recorded by the environment attestor.
// It is the upload twin of --signer-fulcio-token-path.
const archivistaTokenPathFlag = "archivista-token-path"

// maxArchivistaTokenBytes bounds the read. A platform credential is a JWT of
// a few KiB; anything near this size is the wrong file.
const maxArchivistaTokenBytes = 64 << 10

// hasExplicitAuthorization reports whether the operator supplied the
// Archivista credential, by header or by token file. Every path that would
// otherwise attach a stored session or agent bearer stands down for it.
func (o *ArchivistaOptions) hasExplicitAuthorization() bool {
	return o.TokenPath != "" || hasAuthorizationHeader(o.Headers)
}

// applyTokenFile sets the Authorization header from --archivista-token-path.
// A token file beside an Authorization header in --archivista-headers is two
// explicit credentials, and neither silently wins.
func (o *ArchivistaOptions) applyTokenFile(headers http.Header) error {
	if o.TokenPath == "" {
		return nil
	}
	if hasAuthorizationHeader(o.Headers) {
		return fmt.Errorf("--%s and an Authorization header in --archivista-headers both name the Archivista credential; pass one", archivistaTokenPathFlag)
	}
	tok, err := readArchivistaToken(o.TokenPath)
	if err != nil {
		return err
	}
	headers.Set("Authorization", "Bearer "+tok)
	return nil
}

// readArchivistaToken returns the one token in path. The value becomes an
// HTTP header, so anything other than a single run of printable,
// non-space ASCII is refused rather than repaired. Errors never quote the
// file's content.
func readArchivistaToken(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the operator names this file; reading it is the flag's purpose.
	if err != nil {
		return "", fmt.Errorf("--%s: %w", archivistaTokenPathFlag, err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxArchivistaTokenBytes+1))
	if err != nil {
		return "", fmt.Errorf("--%s: read %s: %w", archivistaTokenPathFlag, path, err)
	}
	if len(b) > maxArchivistaTokenBytes {
		return "", fmt.Errorf("--%s: %s is larger than %d bytes, which no platform credential is", archivistaTokenPathFlag, path, maxArchivistaTokenBytes)
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", fmt.Errorf("--%s: %s holds no token", archivistaTokenPathFlag, path)
	}
	for i := 0; i < len(tok); i++ {
		if c := tok[i]; c <= ' ' || c >= 0x7f {
			return "", fmt.Errorf("--%s: %s must hold exactly one token (no spaces, control or non-ASCII bytes); byte %d is not one", archivistaTokenPathFlag, path, i)
		}
	}
	return tok, nil
}
