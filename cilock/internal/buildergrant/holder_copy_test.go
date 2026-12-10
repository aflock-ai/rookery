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

package buildergrant

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestHolder_CurrentIsACopyTheCallerCannotChange(t *testing.T) {
	p := newPKI(t)
	pred := predicate()
	pred.RunnerIDs = []string{"2", "3"}
	var h Holder
	require.NoError(t, h.Refresh(context.Background(), answer(p.grant(t, pred), true, nil), p.trust()))

	st, ok, _ := h.Current()
	require.True(t, ok)
	st.Predicate.RunnerIDs[0] = "999"
	st.Predicate.RefAllowlist[0] = "refs/heads/*"

	again, ok, _ := h.Current()
	require.True(t, ok)
	require.Equal(t, []string{"2", "3"}, again.Predicate.RunnerIDs)
	require.Equal(t, []string{"refs/heads/main"}, again.Predicate.RefAllowlist)
}

// A slow read that started first must not land after a newer one: refreshes run one at a time, so the newest read
// is what the holder ends with.
func TestHolder_RefreshesRunOneAtATime(t *testing.T) {
	p := newPKI(t)
	g := p.grant(t, predicate())
	aIn, aGo := make(chan struct{}), make(chan struct{})
	var aBusy, overlap atomic.Bool
	slow := func(context.Context) ([]byte, bool, error) {
		aBusy.Store(true)
		close(aIn)
		<-aGo
		aBusy.Store(false)
		return g, true, nil
	}
	bIn := make(chan struct{})
	gone := func(context.Context) ([]byte, bool, error) {
		overlap.Store(aBusy.Load())
		close(bIn)
		return nil, false, nil
	}

	var h Holder
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = h.Refresh(context.Background(), slow, p.trust()) }()
	<-aIn
	go func() { defer wg.Done(); _ = h.Refresh(context.Background(), gone, p.trust()) }()
	select {
	case <-bIn:
	case <-time.After(100 * time.Millisecond):
	}
	close(aGo)
	wg.Wait()

	require.False(t, overlap.Load(), "a second read ran while the first was still in flight")
	_, ok, why := h.Current()
	require.False(t, ok, "the older read overwrote the newer one")
	require.Equal(t, ReasonNone, why)
}

// recorder counts every request a client would have sent and sends none.
type recorder struct{ n atomic.Int32 }

func (r *recorder) RoundTrip(*http.Request) (*http.Response, error) {
	r.n.Add(1)
	return nil, errors.New("recorder: no request leaves the test")
}

func TestDoor_RefusesAPlatformInClear(t *testing.T) {
	rec := &recorder{}
	c := &Door{BaseURL: "http://platform.example", HTTP: &http.Client{Transport: rec}, Tenant: tenant, RegistrationID: reg}
	_, _, err := c.Fetch(context.Background())
	require.Error(t, err)
	require.Zero(t, rec.n.Load(), "a platform in clear gets no request at all")
}

// A caller's client keeps its transport but never follows a redirect, and the caller's client is not changed.
func TestDoor_ACallersClientFollowsNoRedirect(t *testing.T) {
	var elsewhere atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		_, _ = w.Write([]byte(`{"nonce":"n-1"}`))
	}))
	t.Cleanup(other.Close)
	d := newDoor(t, http.StatusOK, []byte(`{}`))
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.RequestURI(), http.StatusFound)
	}))
	t.Cleanup(redirect.Close)

	caller := &http.Client{Timeout: 5 * time.Second}
	c := d.client()
	c.BaseURL, c.HTTP = redirect.URL, caller
	_, _, err := c.Fetch(context.Background())
	require.Error(t, err)
	require.Zero(t, elsewhere.Load(), "the redirect was followed")
	require.Nil(t, caller.CheckRedirect, "the caller's client was changed")
}
