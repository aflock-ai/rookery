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

package nodeegress

import (
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

func TestLedgerTotalsStayExactPastTheRecordCap(t *testing.T) {
	allow := []nodeevidence.Endpoint{{Host: allowedHost, Port: 443}, {Host: "api.openai.com", Port: 443}}
	l := newLedger(allow, 9)
	l.max = 2
	for i := range 3 {
		tu := l.open(0, []string{"x-agent-chosen", "h2", "h2"})
		tu.up.Add(int64(10 * (i + 1)))
		tu.down.Add(100)
		l.finish(tu)
	}
	still := l.open(0, nil) // open at report time: counted, closed_at now
	still.up.Add(1)
	l.refuse(nodeevidence.RefusedSNIMismatch)
	l.refuse(nodeevidence.RefusedECH)
	l.refuse(nodeevidence.RefusedSNIMismatch)

	r := l.report()
	require.Equal(t, nodeevidence.StatusObserved, r.Status)
	require.Equal(t, uint64(9), r.ListenerInode)
	require.Equal(t, nodeevidence.AllowlistSHA256(allow), r.ProxyAllowlistSHA256)
	require.Len(t, r.Endpoints, 1, "an endpoint with no connection is left out")
	e := r.Endpoints[0]
	require.Equal(t, [3]int64{4, 61, 300}, [3]int64{e.Connections, e.BytesUp, e.BytesDown})
	require.Equal(t, r.EndedAt, e.LastAt, "the open tunnel ends the window")
	require.Len(t, r.Connections, 2)
	require.Equal(t, int64(2), r.ConnectionsOmitted)
	c := r.Connections[0]
	require.Equal(t, [2]any{allowedHost, 443}, [2]any{c.Host, c.Port})
	require.Equal(t, []string{nodeevidence.ALPNH2, nodeevidence.ALPNOther}, c.ALPN, "client bytes map onto the closed set")
	require.Equal(t, []nodeevidence.EgressRefusal{{Reason: nodeevidence.RefusedECH, Count: 1},
		{Reason: nodeevidence.RefusedSNIMismatch, Count: 2}}, r.Refused)

	l.finish(still)
	r2 := l.report()
	require.Equal(t, e.BytesUp, r2.Endpoints[0].BytesUp, "finishing a tunnel neither loses nor double-counts it")
	require.Equal(t, int64(4), r2.Endpoints[0].Connections)
	require.Equal(t, []string{}, newLedger(allow, 9).open(1, nil).alpn)
}

// Every report is one consistent instant: nothing it holds opened or closed
// after its ended_at, and no duration is negative, however open, finish and
// report interleave.
func TestLedgerReportIsOneInstantUnderConcurrency(t *testing.T) {
	l := newLedger([]nodeevidence.Endpoint{{Host: allowedHost, Port: 443}}, 1)
	l.max = 16 // keeps each report cheap; the totals past the cap are what is checked
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					l.finish(l.open(0, nil))
				}
			}
		}()
	}
	for range 3000 {
		r := l.report()
		require.False(t, r.EndedAt.Before(r.StartedAt))
		for _, c := range r.Connections {
			require.False(t, c.ClosedAt.Before(c.OpenedAt), "a tunnel closed before it opened")
			require.False(t, c.ClosedAt.After(r.EndedAt), "a tunnel closed after the report's end")
		}
		for _, e := range r.Endpoints {
			require.GreaterOrEqual(t, e.OpenMS, int64(0))
			require.False(t, e.LastAt.After(r.EndedAt), "an endpoint active after the report's end")
		}
		for _, ts := range []time.Time{r.StartedAt, r.EndedAt} {
			require.Equal(t, time.UTC, ts.Location(), "reported times are UTC")
		}
	}
	close(stop)
	wg.Wait()
}
