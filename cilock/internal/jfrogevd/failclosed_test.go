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

package jfrogevd

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle/bundletest"
	"github.com/stretchr/testify/require"
)

// Tests for 8d.11 (#14274): jfrog-evidence --replace fails closed, because
// an AppTrust policy or a person reading the evidence tab may not deny on any
// FAILED the way Kyverno does.

func isEvidenceFile(r *http.Request) bool {
	return r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/.evidence/")
}

func sigOf(env dsse.Envelope) string {
	return base64.StdEncoding.EncodeToString(env.Signatures[0].Signature)
}

// liveSigs is the signature of every record on the subject.
func (x fixture) liveSigs() []string {
	x.f.mu.Lock()
	defer x.f.mu.Unlock()
	recs := x.f.records[fmt.Sprintf(subject, x.f.hex)]
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		out = append(out, r.sig)
	}
	return out
}

func (x fixture) spoilFile(file []byte) {
	x.f.mu.Lock()
	defer x.f.mu.Unlock()
	sub := fmt.Sprintf(subject, x.f.hex)
	x.f.records[sub][0].file = file
}

// A newer record --replace cannot read is never taken for an older one: the
// stale verdict is refused before anything is sent (8d.11 rule 1).
func TestReplaceRefusesWhenANewerRecordCannotBeRead(t *testing.T) {
	now := time.Now()
	notStatement, err := json.Marshal(map[string]any{
		"payload": base64.StdEncoding.EncodeToString([]byte("not a statement")), "payloadType": "application/vnd.in-toto+json",
		"signatures": []map[string]string{{"keyid": "k", "sig": "c2ln"}},
	})
	require.NoError(t, err)

	for name, spoil := range map[string]func(t *testing.T, x *fixture){
		"HTTP 500": func(_ *testing.T, x *fixture) {
			x.f.hook = func(w http.ResponseWriter, r *http.Request) bool {
				if isEvidenceFile(r) {
					writeErr(w, http.StatusInternalServerError, "boom")
					return true
				}
				return false
			}
		},
		"timeout": func(_ *testing.T, x *fixture) {
			x.c.HTTP = &http.Client{Timeout: 300 * time.Millisecond}
			x.f.hook = func(_ http.ResponseWriter, r *http.Request) bool {
				if !isEvidenceFile(r) {
					return false
				}
				select {
				case <-r.Context().Done():
				case <-time.After(10 * time.Second):
				}
				return true
			}
		},
		"not an envelope": func(_ *testing.T, x *fixture) { x.spoilFile([]byte("{not json")) },
		"not a statement": func(_ *testing.T, x *fixture) { x.spoilFile(notStatement) },
		"a VSA about another image": func(t *testing.T, x *fixture) {
			other := bundletest.SignedBy(t, x.key, x.tsa.At(now), strings.Repeat("cd", 32), bundletest.VSAType,
				map[string]any{"verificationResult": "FAILED", "timeVerified": now.Format(time.RFC3339Nano)})
			b, err := json.Marshal(other)
			require.NoError(t, err)
			x.spoilFile(b)
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := setup(t)
			newer, older := x.vsa(t, "FAILED", now), x.vsa(t, "PASSED", now.Add(-time.Hour))
			require.NoError(t, x.c.RegisterKey(context.Background(), newer.Signatures[0].KeyID, pubPEM(t, x.key)))
			_, err := Attach(context.Background(), x.c, x.d, newer, Options{})
			require.NoError(t, err)
			spoil(t, &x)

			_, err = Attach(context.Background(), x.c, x.d, older, Options{Replace: true})
			require.ErrorContains(t, err, "nothing was written")
			require.Len(t, x.f.bodies, 1, "the older verdict was never sent")
			require.Equal(t, []string{sigOf(newer)}, x.liveSigs())
		})
	}
}

// A verdict signed at the same time as one already attached neither replaces
// it nor is replaced by it, so --replace would leave two current verdicts.
func TestReplaceRefusesAnEqualVerdict(t *testing.T) {
	x := setup(t)
	now := time.Now()
	there, mine := x.vsa(t, "PASSED", now), x.vsa(t, "FAILED", now)
	require.NoError(t, x.c.RegisterKey(context.Background(), there.Signatures[0].KeyID, pubPEM(t, x.key)))
	_, err := Attach(context.Background(), x.c, x.d, there, Options{})
	require.NoError(t, err)

	_, err = Attach(context.Background(), x.c, x.d, mine, Options{Replace: true})
	require.ErrorContains(t, err, "does not supersede")
	require.Len(t, x.f.bodies, 1, "nothing was sent")
}

// The read after the write must find this evidence. A listing without it (an
// index that lags, or a delete by hand) and with no newer verdict to explain
// it does not confirm the replace.
func TestReplaceFailsWhenItsOwnRecordIsNotListedAfterTheWrite(t *testing.T) {
	x := setup(t)
	env := x.vsa(t, "PASSED", time.Now())
	require.NoError(t, x.c.RegisterKey(context.Background(), env.Signatures[0].KeyID, pubPEM(t, x.key)))
	var lists atomic.Int32
	x.f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/evidence/api/v1/subject/") && lists.Add(1) == 2 {
			_ = json.NewEncoder(w).Encode(map[string]any{"evidence": []any{}})
			return true
		}
		return false
	}
	_, err := Attach(context.Background(), x.c, x.d, env, Options{Replace: true})
	require.ErrorContains(t, err, "no longer lists it")
}

// An unverified record does not count against a verified replace (8d.6), so
// one that cannot be read neither blocks nor fails it: otherwise anyone with
// Annotate could fail every verified --replace with a junk file.
func TestAnUnreadableUnverifiedRecordDoesNotFailAVerifiedReplace(t *testing.T) {
	x := setup(t)
	now := time.Now()
	_, err := Attach(context.Background(), x.c, x.d, x.forged(t, "PASSED", now.Add(-time.Hour)), Options{Bundle: true})
	require.NoError(t, err)
	x.spoilFile([]byte("{junk"))
	good := x.vsa(t, "FAILED", now)
	require.NoError(t, x.c.RegisterKey(context.Background(), good.Signatures[0].KeyID, pubPEM(t, x.key)))

	_, err = Attach(context.Background(), x.c, x.d, good, Options{Replace: true})
	require.NoError(t, err)
	require.Len(t, x.liveSigs(), 2, "the junk record is left, not deleted unread")
}

// Two --replace runs on one subject, the second run entirely inside each of
// the first's requests in turn. JFrog has no conditional write, so the
// first's read after its own write is what decides (8d.11 rule 2): the subject
// ends holding the newest verdict alone, or a run refuses.
func TestConcurrentReplacesEndWithOneVerdictOrARefusal(t *testing.T) {
	now := time.Now()
	for _, pc := range []struct {
		name         string
		a, b         string
		aTime, bTime time.Time
	}{
		{"older PASSED races newer FAILED", "PASSED", "FAILED", now.Add(-time.Hour), now},
		{"newer FAILED races older PASSED", "FAILED", "PASSED", now, now.Add(-time.Hour)},
		{"equal times", "PASSED", "FAILED", now, now},
	} {
		for k := int32(1); ; k++ {
			x := setup(t)
			a, b := x.vsa(t, pc.a, pc.aTime), x.vsa(t, pc.b, pc.bTime)
			require.NoError(t, x.c.RegisterKey(context.Background(), a.Signatures[0].KeyID, pubPEM(t, x.key)))
			var seen atomic.Int32
			var fired atomic.Bool
			var errB error
			x.f.hook = func(_ http.ResponseWriter, _ *http.Request) bool {
				if !fired.Load() && seen.Add(1) == k {
					fired.Store(true)
					_, errB = Attach(context.Background(), x.c, x.d, b, Options{Replace: true})
				}
				return false
			}
			_, errA := Attach(context.Background(), x.c, x.d, a, Options{Replace: true})
			if !fired.Load() {
				require.Greater(t, k, int32(5), "%s: the first run made requests to interleave with", pc.name)
				break
			}
			at := fmt.Sprintf("%s, second run before the first's request %d (errA=%v, errB=%v)", pc.name, k, errA, errB)
			live := x.liveSigs()
			require.False(t, len(live) > 1 && errA == nil && errB == nil, "%s: two live verdicts and both runs exited 0", at)
			if errA == nil {
				require.Equal(t, []string{sigOf(a)}, live, "%s: the first run exited 0, so its verdict is the one attached", at)
			}
			switch {
			case pc.aTime.After(pc.bTime):
				require.Equal(t, []string{sigOf(a)}, live, "%s: only the newest verdict is left", at)
			case pc.bTime.After(pc.aTime):
				require.Equal(t, []string{sigOf(b)}, live, "%s: only the newest verdict is left", at)
			}
		}
	}
}
