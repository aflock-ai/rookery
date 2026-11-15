// jade:ring local

package evidenceindex

import (
	"math/rand"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
)

func init() { validate = (*Tape).Validate }

// Any corruption either fails Validate or leaves a tape that reads without panicking.
func TestCorruptTapeNeverPanicsAfterValidate(t *testing.T) {
	verifySpans = false
	defer func() { verifySpans = true }()
	r := rand.New(rand.NewSource(2))
	benign := 0
	for i := 0; i < 4000; i++ {
		var sb strings.Builder
		genJSON(r, 4, &sb)
		tp, err := BuildWith([]byte(sb.String()), chunkModes[i%len(chunkModes)])
		if err != nil {
			continue
		}
		c := &Tape{src: tp.src, recs: slices.Clone(tp.recs), kidx: slices.Clone(tp.kidx), opts: tp.opts}
		switch r.Intn(3) {
		case 0:
			c.recs[r.Intn(len(c.recs))] ^= 1 << uint(r.Intn(32))
		case 1:
			c.recs[r.Intn(len(c.recs))] = r.Uint32()
		case 2:
			if len(c.kidx) > 0 {
				c.kidx[r.Intn(len(c.kidx))] = r.Uint32()
			}
		}
		if c.Validate() != nil {
			continue
		}
		benign++
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("validated tape panicked: %v\n%s\nrecs=%v\ncorrupt=%v\nkidx=%v\nsrc %.200q", p, debug.Stack(), tp.recs, c.recs, c.kidx, tp.src)
				}
			}()
			sameWalk(t, c.Root(), MapInput(c.Materialize()), "$")
		}()
	}
	t.Logf("%d corruptions were benign and validated", benign)
}

func TestValidateRejectsTruncated(t *testing.T) {
	tp, _ := Build([]byte(`{"a":[1,2,3]}`))
	c := &Tape{src: tp.src, recs: tp.recs[:len(tp.recs)-recWords], kidx: tp.kidx}
	if c.Validate() == nil {
		t.Fatal("truncated tape validated")
	}
	c = &Tape{src: tp.src[:3], recs: tp.recs, kidx: tp.kidx}
	if c.Validate() == nil {
		t.Fatal("tape over shorter source validated")
	}
}
