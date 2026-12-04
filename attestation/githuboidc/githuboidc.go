// Package githuboidc sends the request for a GitHub Actions OIDC token with a
// bounded retry. The Actions token endpoint answers 503 now and then; without a
// retry that one answer fails a customer's whole signing or attestation step
// (v4.10.0's darwin/amd64 build leg lost its artifact store to one, #17846 is the
// module-proxy cousin of the same flake).
package githuboidc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/aflock-ai/rookery/attestation/credguard"
)

// RetryWaits is the pause before each retry: four tries over about 26 seconds.
// A test shortens it.
var RetryWaits = []time.Duration{2 * time.Second, 6 * time.Second, 18 * time.Second}

// Do sends req with client, retrying a connection error, a 5xx or a 429 after each
// of RetryWaits. Any other answer, including a 4xx, returns at once: a refused
// request stays refused. After the last try the final response or error is
// returned unchanged, so a persistent outage still fails closed. The caller
// closes the returned body. Only a request that can be sent again is retried
// (a GET with no body); anything else is sent once.
func Do(client *http.Client, req *http.Request) (*http.Response, error) {
	if client == nil {
		client = http.DefaultClient
	}
	canRetry := req.Body == nil || req.Body == http.NoBody
	for attempt := 0; ; attempt++ {
		resp, err := client.Do(req)
		if !canRetry || !retryable(req, resp, err) || attempt >= len(RetryWaits) {
			return resp, err
		}
		if resp != nil {
			// Drain before reusing the connection. A body that stalls or breaks
			// ends the loop: http.Client.Timeout covers reading the body, and the
			// request context is not cancelled by it, so retrying here would
			// multiply the caller's bound by the tries (Codex, #19618).
			_, drainErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			if drainErr != nil {
				return nil, fmt.Errorf("github oidc: reading the %d answer before a retry: %w", resp.StatusCode, drainErr)
			}
		}
		select {
		case <-req.Context().Done():
			return nil, req.Context().Err()
		case <-time.After(RetryWaits[attempt]):
		}
	}
}

// retryable reports whether another try can change the answer: a connection
// error, a 5xx or a 429. A cleartext refusal (credguard) is not a connection
// error: no try will be admitted. A timeout is not retried: the callers bound the request
// on purpose (a stalled endpoint once parked cilock run for 20 minutes), and four
// tries would multiply that bound. A 4xx is a refusal and stays one.
func retryable(req *http.Request, resp *http.Response, err error) bool {
	if err != nil {
		if errors.Is(err, credguard.ErrCleartextCredential) {
			return false
		}
		var ne net.Error
		timedOut := errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
		return req.Context().Err() == nil && !timedOut
	}
	return resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
}
