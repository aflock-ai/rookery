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
	"context"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/timestamp"
)

// newTimestampers builds one RFC 3161 timestamper per URL. allowHTTP is the
// --timestamp-allow-http / --vsa-timestamp-allow-http opt-in; it warns once
// when it actually lets a plain-HTTP URL through, so the choice shows up in
// the run log.
func newTimestampers(urls []string, allowHTTP bool) []timestamp.Timestamper {
	timestampers := make([]timestamp.Timestamper, 0, len(urls))
	warned := false
	for _, url := range urls {
		opts := []timestamp.TSPTimestamperOption{timestamp.TimestampWithUrl(url)}
		if allowHTTP {
			opts = append(opts, timestamp.TimestampWithAllowInsecureHTTP(true))
			if !warned && strings.HasPrefix(strings.ToLower(url), "http://") {
				log.Warnf("timestamping over plain HTTP (%s): the token is still verified, but the digest being timestamped is visible on the network", tsaLogTarget(url))
				warned = true
			}
		}
		timestampers = append(timestampers, explainedTimestamper{timestamp.NewTimestamper(opts...), tsaLogTarget(url)})
	}
	return timestampers
}

// tsaLogTarget reduces a TSA URL to scheme://host for logging. A TSA URL can
// carry credentials in its userinfo or a token in its query string; neither
// belongs in CI logs.
func tsaLogTarget(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "<unparseable TSA URL>"
	}
	return u.Scheme + "://" + u.Host
}

// explainedTimestamper names the timestamp authority and the way out when it fails: the bare transport error
// ("Post .../api/v1/timestamp: connect: connection refused") said neither which service it was nor what to change.
type explainedTimestamper struct {
	timestamp.Timestamper
	target string
}

func (e explainedTimestamper) Timestamp(ctx context.Context, r io.Reader) ([]byte, error) {
	b, err := e.Timestamper.Timestamp(ctx, r)
	if err != nil {
		return nil, withExit(exitUnavailable, fmt.Errorf("the timestamp authority %s did not timestamp the signature: %w\n"+
			"  the attestation was not signed; check that --platform-url (or --timestamp-servers) names a reachable server,\n"+
			"  or pass --offline to sign with a local key and no platform", e.target, err))
	}
	return b, nil
}
