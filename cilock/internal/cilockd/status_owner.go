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

//go:build unix

package cilockd

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
	"syscall"
	"time"
)

// ProbeOwnerSocket asks the owner's socket whether cilockd answers it. The
// bool is false when there is no socket at the path, so the caller falls back
// to the loopback probe; a socket that is there but not what Verify demands is
// a failed state, never an answer. A socket nobody accepts on (a stale file) is
// no socket: false, so the loopback probe runs.
func ProbeOwnerSocket(ctx context.Context, s OwnerSocket, uid int) (ListenerState, bool) {
	st := ListenerState{URL: "unix:" + s.Path}
	if _, err := os.Lstat(s.Path); errors.Is(err, os.ErrNotExist) {
		return st, false
	}
	if err := s.Verify(uid); err != nil {
		st.Status, st.State, st.Detail = statusFail, stateRefused, err.Error()
		return st, true
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", s.Path)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+ListenAddr+"/", nil)
	if err != nil {
		st.Status, st.State, st.Detail = statusFail, stateNotListening, err.Error()
		return st, true
	}
	req.Header.Set(ProtocolHeader, strconv.Itoa(ProtocolVersion))
	resp, err := client.Do(req)
	if errors.Is(err, syscall.ECONNREFUSED) {
		// A socket left behind by a daemon that is gone, or that now serves
		// loopback: the caller asks the loopback port next.
		return st, false
	}
	if err != nil {
		st.Status, st.State, st.Detail = statusFail, stateNotListening, "nothing answers "+s.Path
		return st, true
	}
	_ = resp.Body.Close()
	if resp.Header.Get(ProtocolHeader) != strconv.Itoa(ProtocolVersion) {
		st.Status, st.State, st.Detail = statusFail, stateNotCilockd, "something answers "+s.Path+" without "+ProtocolHeader+": 1; it is not cilockd"
		return st, true
	}
	if resp.StatusCode >= http.StatusInternalServerError {
		return serviceErrorState(st, resp.StatusCode, ProtocolHeader+" "+strconv.Itoa(ProtocolVersion)), true
	}
	st.Status, st.State = statusPass, stateListening
	return st, true
}
