// jade:ring local

package evidenceindex

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// verifySpans is off for forged tapes: Validate guarantees memory safety, not that a span means the node.
var verifySpans = true

// validate is replaced by the structural validator's tests when it is present.
var validate = func(*Tape) error { return nil }

// refDecode is the reference: what the typed path's decode produces.
func refDecode(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

// rawMarshal is what a hydrated command-run hands json.Marshal on the ordinary
// path: the view bytes, through MarshalJSON.
type rawMarshal []byte

func (r rawMarshal) MarshalJSON() ([]byte, error) { return r, nil }

// refOrdinary is the whole ordinary path over the same bytes, step for step:
// json.Marshal (which validates and compacts MarshalJSON's output), then the
// decoder with UseNumber. The tape path must accept exactly what this accepts and
// materialize exactly what this decodes: a functionary controls these bytes, so a
// byte string the two read differently is an attack, not a curiosity.
func refOrdinary(data []byte) (any, error) {
	b, err := json.Marshal(rawMarshal(data))
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

var seeds = []string{
	`{}`, `[]`, `null`, `true`, `false`, `0`, `-0`, `1e400`, `123456789012345678901234567890`, `1.0E-2`,
	`""`, `"a\u00e9\ud83d\ude00"`, `"\ud800"`, `"\udc00x"`, `"\ud800\u0041"`, `"\ud83d\ud83d\ude00"`,
	"\"\xff\xfe\"", "\"\xed\xa0\x80\"", "\"\xef\xbf\xbd\"", `"\/\b\f\n\r\t\"\\"`,
	`{"a":1,"a":2}`, `{"a":{"x":1},"a":[1]}`, `{"a":1,"b":2,"a":3,"c":4,"b":5}`,
	`{"\u0061":1,"a":2}`, "{\"\xff\":1,\"\xfe\":2}", `{"":1,"\u0000":2}`,
	` { "k" : [ 1 , 2 , { } , [ ] , "s" ] } `, `[[[[[[]]]]]]`, `[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18]`,
	`{"z":1,"y":2,"x":3,"w":4}`, `{"a":[{"b":null}],"c":true}`,
	`{"a":1} x`, `{"a":1}{}`, "[1]\n", "[1]\n\n", `[1]]`, `-01`, `.5`, `1.`, `+1`, `1e`, `-`, `0x10`, `NaN`, `Infinity`, `-Infinity`,
	"\"\u2028\u2029\"", "\"\xe2\x80\xa8\"", `"<>&"`, `"\u003c\u003e\u0026"`, "\"\xc0\xaf\"", "\"\xf4\x90\x80\x80\"", "\"\x7f\"", `"\u0000"`, "\"\t\"",
	`{"a":{"a":{"a":1,"a":2},"a":3},"a":4}`, `[{"k":1,"k":2},{"k":2,"k":1}]`, `{"a":1e999,"b":-1e999,"c":0.0000000000000000000001}`,
	`{"a":"\ud800\udc00","b":"\ud800","c":"\udc00\ud800"}`, `[1,2,3]garbage`, `{"a":1}` + "\x00", "\x00{}", `/*c*/{}`, `{"a":1//c
}`,
	``, ` `, `{`, `[1,]`, `{"a":1,}`, `01`, `1 2`, `"\x"`, "\"\n\"", `nul`, "\xef\xbb\xbf{}", `{"a" 1}`, `[1 2]`,
}

// chunkModes are the builds every differential runs: everything indexed, and
// arrays chunked at several thresholds (1 chunks every non-empty array).
var chunkModes = []Options{{}, {ChunkMinElems: 1}, {ChunkMinElems: 3}, {ChunkMinElems: 17}}

func check(t testing.TB, data []byte) {
	t.Helper()
	ref, refErr := refDecode(data)
	// Three readers of the same bytes must agree on acceptance: json.Valid, the
	// strict decoder, and the ordinary path (Marshal then Decode).
	ord, ordErr := refOrdinary(data)
	if valid := json.Valid(data); valid != (refErr == nil) || valid != (ordErr == nil) {
		t.Fatalf("readers disagree on %q: json.Valid=%v decoder=%v ordinary=%v", data, valid, refErr, ordErr)
	}
	if refErr == nil && !reflect.DeepEqual(ref, ord) {
		t.Fatalf("decoder and ordinary path decode %q differently:\n %#v\n %#v", data, ref, ord)
	}
	for _, o := range chunkModes {
		tp, err := BuildWith(data, o)
		if (refErr == nil) != (err == nil) {
			t.Fatalf("accept mismatch on %q (%+v): ref=%v build=%v", data, o, refErr, err)
		}
		if err != nil {
			continue
		}
		if err := validate(tp); err != nil {
			t.Fatalf("validate %q (%+v): %v", data, o, err)
		}
		if got := tp.Materialize(); !reflect.DeepEqual(got, ord) {
			t.Fatalf("tape differs from the ordinary path on %q (%+v):\n got %#v\nwant %#v", data, o, got, ord)
		}
		if got := tp.Materialize(); !reflect.DeepEqual(got, ref) {
			t.Fatalf("materialize mismatch on %q (%+v):\n got %#v\nwant %#v", data, o, got, ref)
		}
		sameWalk(t, tp.Root(), MapInput(ref), "$")
	}
}

// sameWalk walks both implementations through the Node API and compares everything observable.
func sameWalk(t testing.TB, a, b Node, path string) {
	t.Helper()
	if a.Kind() != b.Kind() || a.Len() != b.Len() {
		t.Fatalf("%s: kind/len %v/%d vs %v/%d", path, a.Kind(), a.Len(), b.Kind(), b.Len())
	}
	av, aok := a.Scalar()
	bv, bok := b.Scalar()
	if aok != bok || !reflect.DeepEqual(av, bv) {
		t.Fatalf("%s: scalar %#v/%v vs %#v/%v", path, av, aok, bv, bok)
	}
	if path == "$" && !reflect.DeepEqual(a.Materialize(), b.Materialize()) {
		t.Fatalf("%s: materialize differs", path)
	}
	if sp, ok := a.(Spanner); ok && verifySpans && len(path) < 200 && (a.Kind() == KindObject || a.Kind() == KindArray) {
		raw, ok := sp.Span()
		if !ok {
			t.Fatalf("%s: container has no span", path)
		}
		if v, err := refDecode(raw); err != nil || !reflect.DeepEqual(v, b.Materialize()) {
			t.Fatalf("%s: span %.80q does not decode to the node (%v)", path, raw, err)
		}
	}
	switch a.Kind() {
	case KindObject:
		var ak, bk []string
		a.Keys(func(k string) bool { ak = append(ak, k); return true })
		b.Keys(func(k string) bool { bk = append(bk, k); return true })
		if !slices.Equal(ak, bk) || !slices.IsSorted(ak) {
			t.Fatalf("%s: keys %q vs %q", path, ak, bk)
		}
		for _, k := range ak {
			ac, ok1 := a.Get(k)
			bc, ok2 := b.Get(k)
			if !ok1 || !ok2 {
				t.Fatalf("%s: Get(%q) missing %v %v", path, k, ok1, ok2)
			}
			sameWalk(t, ac, bc, path+"."+k)
		}
		if _, ok := a.Get("\x00absent\xff"); ok {
			t.Fatalf("%s: phantom key", path)
		}
	case KindArray:
		for i := 0; i < a.Len(); i++ {
			sameWalk(t, a.At(i), b.At(i), fmt.Sprintf("%s[%d]", path, i))
		}
		if a.At(-1) != nil || a.At(a.Len()) != nil {
			t.Fatalf("%s: At out of range not nil", path)
		}
	}
}

func TestSeeds(t *testing.T) {
	for _, s := range seeds {
		check(t, []byte(s))
	}
}

func TestDuplicateKeysLastWins(t *testing.T) {
	tp, err := Build([]byte(`{"a":1,"b":0,"a":{"x":[1]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if tp.Root().Len() != 2 {
		t.Fatalf("len=%d", tp.Root().Len())
	}
	a, _ := tp.Root().Get("a")
	if a.Kind() != KindObject {
		t.Fatalf("first duplicate won")
	}
}

func TestBigNumbersKeepLiteral(t *testing.T) {
	tp, _ := Build([]byte(`[18446744073709551616, 1.000000000000000000001, -0, 1E+2]`))
	var got []string
	for i := 0; i < 4; i++ {
		v, _ := tp.Root().At(i).Scalar()
		got = append(got, string(v.(json.Number)))
	}
	if !slices.Equal(got, []string{"18446744073709551616", "1.000000000000000000001", "-0", "1E+2"}) {
		t.Fatal(got)
	}
}

func TestDeepNestingMatchesDecoderLimit(t *testing.T) {
	for _, d := range []int{1, 100, 9999, 10000, 10001, 20000} {
		check(t, []byte(strings.Repeat("[", d)+strings.Repeat("]", d)))
	}
}

func TestEmptyIsInvalid(t *testing.T) {
	if _, err := Build(nil); !errors.Is(err, ErrInvalidJSON) {
		t.Fatal(err)
	}
}

func TestLargeArrayIndexAndObject(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`{"rows":[`)
	for i := 0; i < 1000; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"k%03d":%d,"s":"v\n%d"}`, 999-i, i, i)
	}
	sb.WriteString(`],"stdout":"hi"}`)
	check(t, []byte(sb.String()))
}

// genJSON builds random documents including nasty keys and strings.
func genJSON(r *rand.Rand, depth int, sb *strings.Builder) {
	str := func() {
		pool := []string{"a", "b", "ab", "é", "\\n", "\\u00e9", "\\ud83d\\ude00", "\\ud800", "\xff", "\\\"", "k", ""}
		sb.WriteByte('"')
		for n := r.Intn(4); n > 0; n-- {
			sb.WriteString(pool[r.Intn(len(pool))])
		}
		sb.WriteByte('"')
	}
	switch k := r.Intn(8); {
	case k < 2 && depth > 0:
		sb.WriteByte('{')
		for n := r.Intn(6); n > 0; n-- {
			str()
			sb.WriteByte(':')
			genJSON(r, depth-1, sb)
			if n > 1 {
				sb.WriteByte(',')
			}
		}
		sb.WriteByte('}')
	case k < 4 && depth > 0:
		sb.WriteByte('[')
		for n := r.Intn(40); n > 0; n-- {
			genJSON(r, depth-1, sb)
			if n > 1 {
				sb.WriteByte(',')
			}
		}
		sb.WriteByte(']')
	case k == 5:
		fmt.Fprintf(sb, "%d", r.Int63()-r.Int63())
	case k == 6:
		sb.WriteString([]string{"true", "false", "null", "1.5e10", "-0.0"}[r.Intn(5)])
	default:
		str()
	}
}

func TestRandomDifferential(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 700; i++ {
		var sb strings.Builder
		genJSON(r, 4, &sb)
		check(t, []byte(sb.String()))
	}
}

// TestMutatedSeedsDifferential is the fuzz corpus run on every go test: each seed
// and each generated document with random byte edits (flip, insert, delete,
// duplicate a span, truncate), checked by the same three-reader differential.
func TestMutatedSeedsDifferential(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	pool := []string{}
	pool = append(pool, seeds...)
	for i := 0; i < 80; i++ {
		var sb strings.Builder
		genJSON(r, 4, &sb)
		pool = append(pool, sb.String())
	}
	special := []byte("\"\\/{}[],:-+.eE0123456789\x00\x7f\xff\xc0\xed\xa0 \t\n\r")
	for round := 0; round < 3000; round++ {
		b := []byte(pool[r.Intn(len(pool))])
		for n := 1 + r.Intn(3); n > 0 && len(b) > 0; n-- {
			i := r.Intn(len(b))
			switch r.Intn(5) {
			case 0:
				b[i] = special[r.Intn(len(special))]
			case 1:
				b = append(b[:i], append([]byte{special[r.Intn(len(special))]}, b[i:]...)...)
			case 2:
				b = append(b[:i], b[i+1:]...)
			case 3:
				j := i + r.Intn(len(b)-i)
				b = append(b[:j], append(append([]byte{}, b[i:j]...), b[j:]...)...)
			default:
				b = b[:i]
			}
		}
		check(t, b)
	}
}

func FuzzTapeDifferential(f *testing.F) {
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) { check(t, data) })
}

// Microbenchmark, not a result: shape of a small attestor body vs a big one.
func BenchmarkBuild(b *testing.B) {
	for _, rows := range []int{10, 100000} {
		var sb strings.Builder
		sb.WriteString(`{"stdout":"x","trace":[`)
		for i := 0; i < rows; i++ {
			if i > 0 {
				sb.WriteByte(',')
			}
			fmt.Fprintf(&sb, `{"pid":%d,"path":"/usr/lib/x%d.so","digest":{"sha256":"%064d"}}`, i, i, i)
		}
		sb.WriteString(`]}`)
		src := []byte(sb.String())
		b.Run(fmt.Sprintf("tape/rows=%d/%dB", rows, len(src)), func(b *testing.B) {
			b.SetBytes(int64(len(src)))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				tp, _ := Build(src)
				if i == 0 {
					b.ReportMetric(float64(tp.Bytes())/float64(len(src)), "tape/src")
				}
			}
		})
		b.Run(fmt.Sprintf("decode/rows=%d", rows), func(b *testing.B) {
			b.SetBytes(int64(len(src)))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				_, _ = refDecode(src)
			}
		})
	}
}

func TestInputsAgree(t *testing.T) {
	type body struct {
		A string         `json:"a"`
		B []int          `json:"b"`
		C map[string]any `json:"c"`
	}
	v := body{A: "x<y>& ", B: []int{1, 2, 3}, C: map[string]any{"k": nil, "j": 1.5}}
	ti, raw, err := FromMarshal(v)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := refDecode(raw)
	if err != nil {
		t.Fatal(err)
	}
	sameWalk(t, ti.Root(), NewMapInput(ref).Root(), "$")
	if err := ti.Tape().Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := NewTapeInput([]byte(`{"a":`)); err == nil {
		t.Fatal("truncated source accepted")
	}
}

func TestRecordOffsetsDoNotWrapAtTheSourceBound(t *testing.T) {
	// A source at MaxSourceLen can hold MaxSourceLen one-byte records; the
	// word offset of the last one must not wrap a uint32.
	last := uint32(MaxSourceLen)
	if got := ro(last); got != int(last)*recWords || got < 0 {
		t.Fatalf("ro(%d) = %d", last, got)
	}
	if int64(MaxSourceLen)*recWords > int64(^uint(0)>>1) {
		t.Fatal("MaxSourceLen times recWords does not fit an int on this platform")
	}
}

func TestSparseTapeDoesNotPinASourceSizedAllocation(t *testing.T) {
	big := []byte(`"` + strings.Repeat("a", 4<<20) + `"`)
	tp, err := Build(big)
	if err != nil {
		t.Fatal(err)
	}
	if tp.Bytes() > 1<<10 {
		t.Fatalf("a one-record tape holds %d bytes", tp.Bytes())
	}
}

// The source a tape indexes is the kept view of a trace, shared by every reader
// of a passed collection. No reader here writes it, and the slices that alias it
// (Span, Text, Field keys) are capacity-clamped so an append cannot write past
// them into the next bytes of the view.
func TestTapeReadersCannotScribbleOnTheSource(t *testing.T) {
	src := []byte(`{"alpha":[1,2,{"x":"yy"}],"beta":{"gamma":"delta","n":12345},"esc\n":"vé"}`)
	backing := bytes.Clone(src)
	tape, err := Build(backing)
	require.NoError(t, err)
	junk := []byte("XXXXXXXXXXXXXXXX")

	var walk func(r Ref)
	walk = func(r Ref) {
		if sp, ok := r.Span(); ok {
			require.Equal(t, len(sp), cap(sp), "Span capacity reaches past the subtree")
			_ = append(sp, junk...)
		}
		if tx, ok := r.Text(); ok {
			_ = append(tx, junk...)
		}
		r.EachField(func(key []byte, v Ref) bool {
			_ = append(key, junk...)
			walk(v)
			return true
		})
		r.Each(func(_ int, v Ref) bool { walk(v); return true })
	}
	walk(tape.Ref())
	_ = tape.Materialize()
	require.Equal(t, src, backing, "a reader or an append rewrote the source")
}
