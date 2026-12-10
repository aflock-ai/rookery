// jade:ring local

package sessionupload

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/agentevent"
	"github.com/klauspost/compress/zstd"
)

// token draws n characters from alphabet, seeded so the shapes are stable.
// The secret shapes are built at run time: a literal would trip the
// repository's own secret scans.
func token(r *rand.Rand, alphabet string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[r.Intn(len(alphabet))]
	}
	return string(b)
}

const (
	alnum  = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	upper7 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	digits = "0123456789"
)

// secretShapes are real token shapes, each in the JSON a harness transcript
// line carries it in.
func secretShapes() map[string]string {
	r := rand.New(rand.NewSource(25177)) //nolint:gosec // test data, not a secret
	key := "-----BEGIN RSA " + "PRIVATE KEY-----\\n" + token(r, alnum, 64) + "\\n" + token(r, alnum, 64) + "\\n-----END RSA " + "PRIVATE KEY-----"
	return map[string]string{
		"github-pat":      "ghp_" + token(r, alnum, 36),
		"aws-access-key":  "AKIA" + token(r, upper7, 16),
		"slack-bot-token": "xoxb-" + token(r, digits, 12) + "-" + token(r, digits, 12) + "-" + token(r, alnum, 24),
		"private-key":     key,
		"pushgate-pgl":    "pgl_" + token(r, alnum, 28),
	}
}

func transcriptLine(text string) []byte {
	b, _ := json.Marshal(map[string]any{
		"type":    "user",
		"message": map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "content": text}}},
	})
	return b
}

func TestRedactReplacesEverySecretShapeWithItsMarker(t *testing.T) {
	scan, err := NewScanner()
	if err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{7}, 32)
	clean := transcriptLine("go test ./... ok, 14 packages")
	for name, secret := range secretShapes() {
		t.Run(name, func(t *testing.T) {
			dirty := transcriptLine("export TOKEN=" + secret + " && run")
			got, n := Redact(salt, [][]byte{clean, dirty, clean}, scan)
			if n != 1 {
				t.Fatalf("redacted %d records, want 1", n)
			}
			if !bytes.Equal(got[0], clean) || !bytes.Equal(got[2], clean) {
				t.Fatal("a clean record was changed")
			}
			leaf := Leaf(salt, dirty)
			want := `{"__cilock_redacted":true,"leaf":"` + hex.EncodeToString(leaf[:]) + `","reason":"secret-scan"}`
			if string(got[1]) != want {
				t.Fatalf("marker = %s, want %s", got[1], want)
			}
			if bytes.Contains(got[1], []byte(secret)) {
				t.Fatal("the marker carries the secret")
			}
		})
	}
}

func TestRedactIgnoresAGitleaksAllowComment(t *testing.T) {
	scan, err := NewScanner()
	if err != nil {
		t.Fatal(err)
	}
	line := transcriptLine("token " + secretShapes()["github-pat"] + " // gitleaks:allow")
	if _, n := Redact(make([]byte, 32), [][]byte{line}, scan); n != 1 {
		t.Fatal("a gitleaks:allow comment in the transcript kept a secret in the segment")
	}
}

func TestRedactMarksARecordThatLooksLikeAMarker(t *testing.T) {
	salt := make([]byte, 32)
	fake := []byte(`{"__cilock_redacted":true,"leaf":"` + strings.Repeat("ab", 32) + `","reason":"owner"}`)
	got, n := Redact(salt, [][]byte{fake}, func([]byte) bool { return false })
	leaf := Leaf(salt, fake)
	if n != 1 || !bytes.Contains(got[0], []byte(hex.EncodeToString(leaf[:]))) {
		t.Fatalf("a record shaped like a marker was kept with the leaf it claims: %s", got[0])
	}
}

// decode is the platform's reading of a segment (judge-api/pkg/agentsessions
// Decode), written again here: one zstd frame, header, to-from records.
func decode(t *testing.T, obj []byte) (Header, [][]byte) {
	t.Helper()
	d, err := zstd.NewReader(bytes.NewReader(obj))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	plain, err := io.ReadAll(d)
	if err != nil {
		t.Fatal(err)
	}
	head, rest, _ := bytes.Cut(plain, []byte("\n"))
	var h Header
	dec := json.NewDecoder(bytes.NewReader(head))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&h); err != nil {
		t.Fatalf("header: %v", err)
	}
	recs := bytes.SplitN(rest, []byte("\n"), int(h.To-h.From)+1) //nolint:gosec // test sizes
	if uint64(len(recs)) != h.To-h.From {
		t.Fatalf("%d records for range %d-%d", len(recs), h.From, h.To)
	}
	return h, recs
}

// fold is the platform's root check (judge-api/pkg/agentsessions Extend),
// written again here: push the frontier, append each leaf, merging equal
// subtrees, then fold right to left.
func fold(t *testing.T, frontier []string, from uint64, leaves []agentevent.Hash) string {
	t.Helper()
	type node struct {
		size uint64
		hash []byte
	}
	var stack []node
	rest := from
	for _, f := range frontier {
		h, err := hex.DecodeString(f)
		if err != nil || len(h) != 32 {
			t.Fatalf("frontier hash %q", f)
		}
		size := uint64(1)
		for size*2 <= rest {
			size *= 2
		}
		stack = append(stack, node{size, h})
		rest -= size
	}
	if rest != 0 {
		t.Fatalf("frontier of %d hashes leaves %d of %d leaves uncovered", len(frontier), rest, from)
	}
	inner := func(l, r []byte) []byte {
		s := sha256.Sum256(append(append([]byte{1}, l...), r...))
		return s[:]
	}
	for _, l := range leaves {
		stack = append(stack, node{1, append([]byte(nil), l[:]...)})
		for len(stack) >= 2 && stack[len(stack)-1].size == stack[len(stack)-2].size {
			a, b := stack[len(stack)-2], stack[len(stack)-1]
			stack = append(stack[:len(stack)-2], node{a.size * 2, inner(a.hash, b.hash)})
		}
	}
	acc := stack[len(stack)-1].hash
	for i := len(stack) - 2; i >= 0; i-- {
		acc = inner(stack[i].hash, acc)
	}
	return hex.EncodeToString(acc)
}

// The frontier of [0, from) and the segment's leaves, a redacted record's
// taken from its marker, recompute the signed root at every split.
func TestFrontierAndSegmentRecomputeTheSignedRoot(t *testing.T) {
	salt := bytes.Repeat([]byte{9}, 32)
	lines := make([][]byte, 0, 70)
	leaves := make([]agentevent.Hash, 0, 70)
	for i := range 70 {
		l := transcriptLine(fmt.Sprintf("record %d", i))
		lines = append(lines, l)
		leaves = append(leaves, Leaf(salt, l))
	}
	flagged := func(r []byte) bool { return bytes.Contains(r, []byte("record 3")) }
	for to := 1; to <= len(lines); to++ {
		signed := agentevent.HeadOf(leaves[:to])
		for from := 0; from < to; from++ {
			recs, _ := Redact(salt, lines[from:to], flagged)
			h := Header{Session: "0b7f2a4e-1c3d-5e6f-8a9b-0c1d2e3f4a5b", From: uint64(from), To: uint64(to), Salt: hex.EncodeToString(salt), Harness: "claude-code", Adapter: "claude-code"} //nolint:gosec // test sizes
			obj, err := Encode(h, recs)
			if err != nil {
				t.Fatal(err)
			}
			got, recs := decode(t, obj)
			if got.V != 1 || got.From != uint64(from) || got.To != uint64(to) { //nolint:gosec // test sizes
				t.Fatalf("header %+v", got)
			}
			segLeaves := make([]agentevent.Hash, len(recs))
			for i, r := range recs {
				var m marker
				if json.Unmarshal(r, &m) == nil && m.Redacted {
					b, _ := hex.DecodeString(m.Leaf)
					copy(segLeaves[i][:], b)
					continue
				}
				segLeaves[i] = Leaf(salt, r)
			}
			f := Frontier(leaves[:from])
			if root := fold(t, f, uint64(from), segLeaves); root != signed.Root { //nolint:gosec // test sizes
				t.Fatalf("[%d, %d): frontier and segment fold to %s, signed root is %s", from, to, root, signed.Root)
			}
		}
	}
}

func TestEncodeRefusesARangeItDoesNotHold(t *testing.T) {
	h := Header{From: 3, To: 5}
	if _, err := Encode(h, [][]byte{[]byte("a")}); err == nil {
		t.Fatal("two records' range encoded with one record")
	}
	if _, err := Encode(h, [][]byte{[]byte("a"), []byte("b\nc")}); err == nil {
		t.Fatal("a record holding a newline encoded")
	}
}
