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

// jade:ring local

package nodesigner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// inventoryBody is a file inventory of n product entries, as the product
// attestor detaches it.
func inventoryBody(t *testing.T, kind string, n int) []byte {
	t.Helper()
	entries := make([]fileinventory.Entry, n)
	for i := range entries {
		sum := sha256.Sum256([]byte(fmt.Sprint(i)))
		entries[i] = fileinventory.Entry{Path: fmt.Sprintf("usr/share/doc/package-%06d/changelog.Debian.gz", i), FileDigest: hex.EncodeToString(sum[:])}
	}
	_, body, err := fileinventory.Encode(kind, "walk", entries)
	require.NoError(t, err)
	return body
}

// inventoryStatement frames body exactly as the local path frames a
// companion under the node (workflow.companionFraming with the launch
// receipt as the companion subject): its own subject, led by the receipt.
func inventoryStatement(t *testing.T, kind string, body []byte) []byte {
	t.Helper()
	companion := attestation.NewInventoryCompanion(kind, body)
	predicate, err := json.Marshal(companion)
	require.NoError(t, err)
	subjects := companion.(attestation.Subjecter).Subjects()
	receipt, err := cryptoutil.NewDigestSet(map[string]string{nodeevidence.LaunchReceiptDigest: testReceipt})
	require.NoError(t, err)
	subjects[nodeevidence.SubjectLaunchReceipt] = receipt
	st, err := intoto.NewStatementV1WithLeadingSubjects(fileinventory.Type, predicate, subjects, []string{nodeevidence.SubjectLaunchReceipt})
	require.NoError(t, err)
	b, err := json.Marshal(&st)
	require.NoError(t, err)
	return b
}

// withInventoryCeiling lowers the file-inventory ceiling so a test can cross
// it with kilobytes instead of 64 MiB.
func withInventoryCeiling(t *testing.T, n int) {
	t.Helper()
	old := inventoryStatementBytes
	inventoryStatementBytes = n
	t.Cleanup(func() { inventoryStatementBytes = old })
}

// A detached product inventory is a companion: it is held to its own kind's
// ceiling, not the collection cap, so one larger than the collection cap signs.
func TestSignerSignsAnInventoryCompanionOverTheCollectionCap(t *testing.T) {
	payload := inventoryStatement(t, "product", inventoryBody(t, "product", 2000))
	require.Greater(t, len(payload), testMax, "the fixture must exceed the collection cap")
	b := &fakeBackend{}
	res := serve(t, newServer(b), request(payload, nil))
	require.Nil(t, res.Refusal, "%+v", res.Refusal)
	assert.Equal(t, payload, b.payload, "the node signs the exact bytes it checked")
}

// The material inventory is the same kind of companion.
func TestSignerSignsAMaterialInventoryCompanion(t *testing.T) {
	payload := inventoryStatement(t, "material", inventoryBody(t, "material", 10))
	res := serve(t, newServer(&fakeBackend{}), request(payload, nil))
	require.Nil(t, res.Refusal, "%+v", res.Refusal)
}

// A companion over its own kind's ceiling is refused by name, with the size
// and the limit the node measured.
func TestSignerRefusesAnInventoryOverItsOwnCeiling(t *testing.T) {
	payload := inventoryStatement(t, "product", inventoryBody(t, "product", 2000))
	withInventoryCeiling(t, len(payload)-1)
	b := &fakeBackend{}
	res := serve(t, newServer(b), request(payload, nil))
	require.NotNil(t, res.Refusal)
	assert.Equal(t, nodeevidence.RefuseSignerOversize, res.Refusal.Code)
	assert.Contains(t, res.Refusal.Message, fmt.Sprint(len(payload)), "the size is named")
	assert.Contains(t, res.Refusal.Message, fmt.Sprint(len(payload)-1), "the limit is named")
	assert.Zero(t, b.calls)
}

// A collection over the collection cap is refused by name with size and
// limit, even though a companion of that size would sign.
func TestSignerRefusesACollectionOverTheCollectionCapByName(t *testing.T) {
	payload := statement(func(s map[string]any) { s["predicate"] = map[string]any{"pad": strings.Repeat("a", 2*testMax)} })
	b := &fakeBackend{}
	res := serve(t, newServer(b), request(payload, nil))
	require.NotNil(t, res.Refusal)
	assert.Equal(t, nodeevidence.RefuseSignerOversize, res.Refusal.Code)
	assert.Contains(t, res.Refusal.Message, fmt.Sprint(len(payload)))
	assert.Contains(t, res.Refusal.Message, fmt.Sprint(testMax))
	assert.Zero(t, b.calls)
}

// The companion ceiling is earned by shape, never by the predicate type the
// agent wrote: a statement that claims the file-inventory type must be framed
// exactly as the local path frames a companion, or it is refused.
func TestSignerRefusesAnInventoryOfTheWrongShape(t *testing.T) {
	body := inventoryBody(t, "product", 3)
	good := map[string]any{}
	require.NoError(t, json.Unmarshal(inventoryStatement(t, "product", body), &good))
	receipt := map[string]any{"name": nodeevidence.SubjectLaunchReceipt, "digest": map[string]any{nodeevidence.LaunchReceiptDigest: testReceipt}}
	sum := sha256.Sum256(body)
	own := func(name, digest string) map[string]any {
		return map[string]any{"name": name, "digest": map[string]any{"sha256": digest}}
	}
	cases := []struct {
		name string
		edit func(map[string]any)
	}{
		{"a collection body under the inventory type", func(s map[string]any) {
			s["predicate"] = map[string]any{"name": "step", "pad": strings.Repeat("a", 2*testMax)}
		}},
		{"a collection's subjects", func(s map[string]any) {
			s["subject"] = []any{receipt, own("product", strings.Repeat("ab", 32))}
		}},
		{"a parent subject merged in", func(s map[string]any) {
			s["subject"] = append(s["subject"].([]any), own("git:commit", strings.Repeat("cd", 32)))
		}},
		{"the receipt alone", func(s map[string]any) { s["subject"] = []any{receipt} }},
		{"an own subject over other bytes", func(s map[string]any) {
			s["subject"] = []any{receipt, own(fileinventory.SubjectName("product"), strings.Repeat("ef", 32))}
		}},
		{"an own subject naming the other kind", func(s map[string]any) {
			s["subject"] = []any{receipt, own(fileinventory.SubjectName("material"), hex.EncodeToString(sum[:]))}
		}},
		{"an own subject with a second digest", func(s map[string]any) {
			d := own(fileinventory.SubjectName("product"), hex.EncodeToString(sum[:]))
			d["digest"].(map[string]any)["sha1"] = strings.Repeat("ab", 20)
			s["subject"] = []any{receipt, d}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := map[string]any{}
			raw, _ := json.Marshal(good)
			require.NoError(t, json.Unmarshal(raw, &s))
			tc.edit(s)
			payload, _ := json.Marshal(s)
			b := &fakeBackend{}
			res := serve(t, newServer(b), request(payload, nil))
			require.NotNil(t, res.Refusal)
			assert.Equal(t, nodeevidence.RefuseSignerRequest, res.Refusal.Code, res.Refusal.Message)
			assert.Zero(t, b.calls, "nothing reaches the signer")
		})
	}
}

// A request line over every ceiling is answered with the named refusal on a
// real socket, after the node reads the rest of the line, so the agent sees
// node-signer-oversize rather than a broken pipe it would read as an
// unreachable signer.
func TestSignerAnswersAnOversizeLineInsteadOfClosing(t *testing.T) {
	withInventoryCeiling(t, 2*testMax)
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	s := newServer(&fakeBackend{})
	done := make(chan error, 1)
	go func() {
		done <- s.Serve(t.Context(), server)
		_ = server.Close()
	}()
	payload := statement(func(m map[string]any) { m["predicate"] = map[string]any{"pad": strings.Repeat("a", 8*testMax)} })
	// net.Pipe is unbuffered: this write completes only if the node reads
	// the whole line before it answers.
	_, err := client.Write([]byte(request(payload, nil)))
	require.NoError(t, err, "the node reads the whole line")
	var res nodeevidence.SignResult
	require.NoError(t, nodeevidence.ReadSignLine(client, 1<<16, &res))
	require.NotNil(t, res.Refusal)
	assert.Equal(t, nodeevidence.RefuseSignerOversize, res.Refusal.Code)
	require.NoError(t, <-done)
}

// A complete request line that ends one byte over a cap, its newline in the
// last chunk read, is answered at once. The node must not wait for a second
// newline that never comes: the agent has sent everything and is reading.
func TestSignerAnswersALineEndingJustOverEachCap(t *testing.T) {
	withInventoryCeiling(t, 2*testMax)
	cases := []struct {
		name string
		cap  int
		code string
	}{
		// Over the collection line: read in full under the large slot, then
		// decoded and refused as malformed (the bytes are not JSON).
		{"collection line cap", nodeevidence.SignRequestLineCap(testMax), nodeevidence.RefuseSignerRequest},
		// Over every cap: refused by name with nothing left to drain.
		{"largest line cap", nodeevidence.SignRequestLineCap(MaxRequestStatementBytes(testMax)), nodeevidence.RefuseSignerOversize},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server, client := net.Pipe()
			defer func() { _ = client.Close() }()
			require.NoError(t, client.SetDeadline(time.Now().Add(10*time.Second)))
			done := make(chan error, 1)
			go func() {
				done <- newServer(&fakeBackend{}).Serve(t.Context(), server)
				_ = server.Close()
			}()
			line := []byte(strings.Repeat("x", tc.cap) + "\n") // cap+1 bytes, the newline last
			go func() { _, _ = client.Write(line) }()
			var res nodeevidence.SignResult
			require.NoError(t, nodeevidence.ReadSignLine(client, 1<<16, &res), "the node answers a complete line without waiting for more")
			require.NotNil(t, res.Refusal)
			assert.Equal(t, tc.code, res.Refusal.Code, res.Refusal.Message)
			require.NoError(t, <-done)
		})
	}
}
