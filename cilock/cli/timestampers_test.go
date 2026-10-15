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

package cli

import (
	"bytes"
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --timestamp-allow-http must reach every timestamper newTimestampers builds,
// and leaving it off must keep the HTTPS-only default. A cancelled context
// stops each request before it leaves the machine, so the only error that can
// differ between the two cases is the URL check.
func TestNewTimestampers_AllowHTTP(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	urls := []string{"http://timestamp.digicert.com", "http://tsa.example.com/rfc3161"}

	for _, ts := range newTimestampers(urls, false) {
		_, err := ts.Timestamp(ctx, bytes.NewReader([]byte("x")))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must use HTTPS")
	}

	built := newTimestampers(urls, true)
	require.Len(t, built, len(urls))
	for _, ts := range built {
		_, err := ts.Timestamp(ctx, bytes.NewReader([]byte("x")))
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "must use HTTPS")
		assert.ErrorIs(t, err, context.Canceled)
	}
}

// The plain-HTTP warning must not leak credentials or tokens carried in the
// TSA URL into CI logs.
func TestTSALogTarget_RedactsCredentialsAndQuery(t *testing.T) {
	cases := map[string]string{
		"http://user:password@tsa.example.com/rfc3161?token=s3cret": "http://tsa.example.com",
		"http://tsa.example.com:8080/path#frag":                     "http://tsa.example.com:8080",
		"http://timestamp.digicert.com":                             "http://timestamp.digicert.com",
		"::not a url":                                               "<unparseable TSA URL>",
	}
	for in, want := range cases {
		got := tsaLogTarget(in)
		assert.Equal(t, want, got, in)
		assert.NotContains(t, got, "password")
		assert.NotContains(t, got, "s3cret")
	}
}
