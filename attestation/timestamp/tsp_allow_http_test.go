// Copyright 2026 The Witness Contributors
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

package timestamp

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Some public TSAs (DigiCert's timestamp.digicert.com among them) answer
// RFC 3161 on plain HTTP only. The opt-in lets an operator name such a TSA
// without weakening the default, and without loosening anything but the
// scheme: the token is still CMS-verified and bound to the request's imprint
// and nonce, so a network attacker can drop the request but cannot forge it.
func TestValidateURL_AllowInsecureHTTP(t *testing.T) {
	tests := []struct {
		name      string
		url       string
		allowHTTP bool
		errMsg    string // empty means no error
	}{
		{"public http rejected by default", "http://timestamp.digicert.com", false, "must use HTTPS"},
		{"public http allowed with opt-in", "http://timestamp.digicert.com", true, ""},
		{"https unaffected by opt-in", "https://timestamp.example.com/tsa", true, ""},
		{"ftp still rejected with opt-in", "ftp://timestamp.example.com/ts", true, "must use HTTP or HTTPS"},
		{"file still rejected with opt-in", "file:///etc/passwd", true, "must use HTTP or HTTPS"},
		{"empty scheme still rejected with opt-in", "timestamp.example.com", true, "must use HTTP or HTTPS"},
		{"no host still rejected with opt-in", "http://", true, "no host"},
		{"upper-case HTTP scheme allowed with opt-in", "HTTP://timestamp.digicert.com", true, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateTSAURL(tc.url, tc.allowHTTP)
			if tc.errMsg == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.errMsg)
		})
	}
}

// The option must reach the request path: Timestamp validates at request
// time, so a timestamper built with the opt-in must get past validation and
// fail only on the (cancelled) network call.
func TestTimestamper_AllowInsecureHTTPOptionReachesRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	without := NewTimestamper(TimestampWithUrl("http://timestamp.digicert.com"))
	_, err := without.Timestamp(ctx, bytes.NewReader([]byte("x")))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must use HTTPS")

	with := NewTimestamper(TimestampWithUrl("http://timestamp.digicert.com"), TimestampWithAllowInsecureHTTP(true))
	_, err = with.Timestamp(ctx, bytes.NewReader([]byte("x")))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "must use HTTPS")
	assert.ErrorIs(t, err, context.Canceled)
}
