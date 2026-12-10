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

package cilockd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"
)

const (
	statusPass        = "pass"
	statusFail        = "fail"
	stateNotListening = "not-listening"
	stateNotCilockd   = "not-cilockd"
	// stateWrongProtocol is cilockd itself, reached through a verified door,
	// speaking another protocol version than this cilock.
	stateWrongProtocol = "wrong-protocol"
	// stateServiceError is cilockd itself (reached through a verified door,
	// or naming this cilock's protocol) failing the request with a server
	// error.
	stateServiceError = "service-error"
	stateListening    = "listening"
	stateRefused      = "refused"
)

// ListenerState is the daemon-listener check (§11.3). Status is pass or fail.
// StateNotListening is the State of a probe that nothing answered.
const StateNotListening = stateNotListening

type ListenerState struct {
	Status string `json:"status"`
	State  string `json:"state"` // listening | not-listening | not-cilockd | wrong-protocol (a pipe adds refused and unreadable)
	URL    string `json:"url"`
	Detail string `json:"detail,omitempty"`
	// Kind is why a failed probe failed, for the degraded server's guidance
	// (a Down* constant); empty where the channel gives one text for all.
	Kind string `json:"-"`
}

// ProbeListener asks addr whether cilockd answers it. A process that answers
// without the Cilockd-Protocol response header is something else holding the
// port (T5). This is Declared: the uid check of §3.3 that would name the
// holder is not built yet, so a squatter that copies the header passes.
func ProbeListener(ctx context.Context, addr string) ListenerState {
	st := ListenerState{URL: "http://" + addr}
	// No proxy: HTTP_PROXY must not route a loopback probe off the box.
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{}).DialContext},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, st.URL+"/", nil)
	if err != nil {
		return ListenerState{Status: statusFail, State: stateNotListening, URL: st.URL, Detail: err.Error()}
	}
	req.Header.Set(ProtocolHeader, strconv.Itoa(ProtocolVersion))
	resp, err := client.Do(req)
	if err != nil {
		st.Status, st.State, st.Detail = statusFail, stateNotListening, err.Error()
		var op *net.OpError
		if errors.As(err, &op) && op.Op == "dial" {
			st.Detail = "nothing answers " + addr
		}
		return st
	}
	_ = resp.Body.Close()
	if resp.Header.Get(ProtocolHeader) != strconv.Itoa(ProtocolVersion) {
		st.Status, st.State = statusFail, stateNotCilockd
		st.Detail = "something answers " + addr + " without " + ProtocolHeader + ": 1; it is not cilockd"
		return st
	}
	if resp.StatusCode >= http.StatusInternalServerError {
		return serviceErrorState(st, resp.StatusCode, ProtocolHeader+" "+strconv.Itoa(ProtocolVersion))
	}
	st.Status, st.State = statusPass, stateListening
	return st
}

// serviceErrorState is st failed by cilockd answering with a server error
// (code), carrying named (its protocol header, or the lack of one). A pass
// would hide the failure and a version mismatch would send the user to
// reinstall, which does not mend it (#25520, #25583).
func serviceErrorState(st ListenerState, code int, named string) ListenerState {
	st.Status, st.State, st.Kind = statusFail, stateServiceError, DownServiceError
	st.Detail = fmt.Sprintf("cilockd answers %s with HTTP %d and %s: the service failed the request", st.URL, code, named)
	return st
}
