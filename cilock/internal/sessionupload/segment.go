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

// Package sessionupload builds the segments an agent session's transcript
// log is uploaded in (docs/design/planned/agent-sessions.md 13.2, 13.3).
//
// A segment holds records [from, to) of one epoch: a header line, then one
// line per record, the raw transcript line byte for byte or, for a record the
// secret scan flags, the redaction marker that carries its leaf. The leaf
// never changes, so the platform recomputes the tree from the frontier of
// [0, from) and the segment's leaves, and the signed head still verifies.
package sessionupload

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/bits"

	"github.com/aflock-ai/rookery/cilock/agentevent"
	"github.com/aflock-ai/rookery/plugins/attestors/secretscan"
	"github.com/klauspost/compress/zstd"
)

// ReasonSecretScan is the marker reason for a record the secret scan flagged.
const ReasonSecretScan = "secret-scan"

// markerPrefix is how every marker line starts; the platform reads a record
// with this prefix as a marker (judge-api/pkg/agentsessions ParseMarker).
var markerPrefix = []byte(`{"__cilock_redacted"`)

// Leaf is a record's leaf, SHA-256(salt || 0x00 || line) (13.1).
func Leaf(salt, line []byte) agentevent.Hash {
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte{0x00})
	h.Write(line)
	var out agentevent.Hash
	h.Sum(out[:0])
	return out
}

// marker is the 13.2 redaction marker; field order is the wire order.
type marker struct {
	Redacted bool   `json:"__cilock_redacted"`
	Leaf     string `json:"leaf"`
	Reason   string `json:"reason"`
}

// MarkerLine is the marker that stands in for a record whose leaf is leaf.
func MarkerLine(leaf agentevent.Hash) []byte {
	b, _ := json.Marshal(marker{Redacted: true, Leaf: hex.EncodeToString(leaf[:]), Reason: ReasonSecretScan}) //nolint:errchkjson // three plain fields
	return b
}

// Scanner reports whether a record holds a secret.
type Scanner func(record []byte) bool

// NewScanner is the cred-leak attestor's default rule set
// (secretscan.DefaultDetector: gitleaks' rules and cilock's own token shapes,
// gitleaks:allow not trusted), the scan push-tests runs. A detector keeps
// every finding it reports, so build one per segment.
func NewScanner() (Scanner, error) {
	d, err := secretscan.DefaultDetector()
	if err != nil {
		return nil, fmt.Errorf("the secret scan: %w", err)
	}
	return func(record []byte) bool { return len(d.DetectBytes(record)) > 0 }, nil
}

// Redact returns records with every record scan flags replaced by its
// marker, and how many it replaced. A raw record that starts like a marker is
// replaced too: the platform would read it as one and take the leaf it
// claims, so the segment would not verify.
func Redact(salt []byte, records [][]byte, scan Scanner) ([][]byte, int) {
	out := make([][]byte, len(records))
	n := 0
	for i, r := range records {
		if bytes.HasPrefix(r, markerPrefix) || scan(r) {
			out[i] = MarkerLine(Leaf(salt, r))
			n++
			continue
		}
		out[i] = r
	}
	return out, n
}

// Header is a segment's first line (13.2).
type Header struct {
	V       int    `json:"v"`
	Session string `json:"session"`
	Epoch   int    `json:"epoch"`
	From    uint64 `json:"from"`
	To      uint64 `json:"to"`
	Salt    string `json:"salt"`
	Harness string `json:"harness"`
	Adapter string `json:"adapter"`
}

// Encode is the segment object: one zstd frame (level 3) of the header line
// and the records, joined by newlines, with no newline after the last.
func Encode(h Header, records [][]byte) ([]byte, error) {
	if h.To <= h.From || h.To-h.From != uint64(len(records)) {
		return nil, fmt.Errorf("a segment of records [%d, %d) holds %d records", h.From, h.To, len(records))
	}
	for i, r := range records {
		if bytes.IndexByte(r, '\n') >= 0 {
			return nil, fmt.Errorf("record %d holds a newline", h.From+uint64(i))
		}
	}
	h.V = 1
	head, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	var plain bytes.Buffer
	plain.Write(head)
	for _, r := range records {
		plain.WriteByte('\n')
		plain.Write(r)
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer enc.Close() //nolint:errcheck // EncodeAll holds no stream state
	return enc.EncodeAll(plain.Bytes(), nil), nil
}

// Frontier is the RFC 6962 compact range of leaves (the X-Tree-Frontier of a
// segment that starts at len(leaves)): the root of each perfect subtree the
// binary expansion of len(leaves) names, largest first, as lowercase hex. It
// is popcount(len(leaves)) hashes, none for no leaves.
func Frontier(leaves []agentevent.Hash) []string {
	out := make([]string, 0, bits.OnesCount(uint(len(leaves))))
	for off, rest := 0, len(leaves); rest > 0; {
		size := 1 << (bits.Len(uint(rest)) - 1)
		r := agentevent.Root(leaves[off : off+size])
		out = append(out, hex.EncodeToString(r[:]))
		off += size
		rest -= size
	}
	return out
}
