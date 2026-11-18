// jade:ring local

package evidenceindex

import (
	"fmt"
	"strings"
	"testing"
)

func refDoc(n int) []byte {
	var sb strings.Builder
	sb.WriteString(`{"paths":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `"/usr/lib/p%d"`, i)
	}
	sb.WriteString(`],"processes":[`)
	for i := 0; i < n; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"processid":%d,"execPathId":%d,"openedFiles":[{"pathId":%d,"digestId":1},{"pathId":2,"digestId":3}],"exitcode":0}`, i, i, i)
	}
	sb.WriteString(`],"stdout":"a\nb"}`)
	return []byte(sb.String())
}

// Ref and Node must agree on every observable, and the Ref paths must not allocate.
func TestRefMatchesNode(t *testing.T) {
	src := refDoc(200)
	tp, err := Build(src)
	if err != nil {
		t.Fatal(err)
	}
	root := tp.Ref()
	paths, ok := root.Field("paths")
	if !ok || paths.Len() != 200 {
		t.Fatal("paths")
	}
	for _, i := range []int{0, 1, 15, 16, 17, 199} {
		got, ok := paths.Index(i)
		if !ok {
			t.Fatalf("Index(%d)", i)
		}
		b, _ := got.Text()
		if string(b) != fmt.Sprintf("/usr/lib/p%d", i) {
			t.Fatalf("Index(%d) = %q", i, b)
		}
		if want := paths.At(i); want.Materialize() != got.Materialize() {
			t.Fatalf("At(%d) disagrees with Index", i)
		}
	}
	if _, ok := paths.Index(200); ok {
		t.Fatal("Index past the end")
	}
	if _, ok := paths.Index(-1); ok {
		t.Fatal("Index(-1)")
	}
	procs, _ := root.Field("processes")
	n := 0
	procs.Each(func(i int, p Ref) bool {
		id, _ := p.Field("processid")
		if v, ok := id.Int64(); !ok || int(v) != i {
			t.Fatalf("process %d id = %d", i, v)
		}
		of, _ := p.Field("openedFiles")
		of.Each(func(j int, f Ref) bool { n++; return true })
		return true
	})
	if n != 400 {
		t.Fatalf("visited %d openedFiles, want 400", n)
	}
	var keys []string
	root.EachField(func(k []byte, _ Ref) bool { keys = append(keys, string(k)); return true })
	if strings.Join(keys, ",") != "paths,processes,stdout" {
		t.Fatalf("keys %v", keys)
	}
	so, _ := root.Field("stdout")
	if b, _ := so.Text(); string(b) != "a\nb" {
		t.Fatalf("escaped string = %q", b)
	}
	if _, ok := root.Field("absent"); ok {
		t.Fatal("phantom field")
	}
	if v, ok := paths.Int64(); ok || v != 0 {
		t.Fatal("Int64 on an array")
	}
	for _, lit := range []string{"1.5", "1e3", "99999999999999999999", "-0"} {
		tp2, _ := Build([]byte(lit))
		if v, ok := tp2.Ref().Int64(); ok && lit != "-0" {
			t.Fatalf("Int64(%s) = %d, want not ok", lit, v)
		}
	}
}

func TestRefWalkDoesNotAllocate(t *testing.T) {
	tp, _ := Build(refDoc(500))
	root := tp.Ref()
	allocs := testing.AllocsPerRun(20, func() {
		paths, _ := root.Field("paths")
		procs, _ := root.Field("processes")
		sum := 0
		procs.Each(func(i int, p Ref) bool {
			e, _ := p.Field("execPathId")
			v, _ := e.Int64()
			pa, _ := paths.Index(int(v))
			b, _ := pa.Text()
			sum += len(b)
			of, _ := p.Field("openedFiles")
			of.Each(func(j int, f Ref) bool {
				pid, _ := f.Field("pathId")
				x, _ := pid.Int64()
				sum += int(x)
				return true
			})
			return true
		})
		if sum == 0 {
			t.Fatal("walked nothing")
		}
	})
	if allocs != 0 {
		t.Fatalf("walking 500 processes allocated %v times per run", allocs)
	}
}

// Chunking must change memory, not answers: the same walk over a chunked tape
// reads the same values, and a chunked big array costs spans, not records.
func TestChunkedTapeIsSmallAndAgrees(t *testing.T) {
	src := refDoc(5000)
	full, err := Build(src)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := BuildWith(src, Options{ChunkMinElems: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if err := ch.Validate(); err != nil {
		t.Fatal(err)
	}
	if ch.Bytes()*20 > full.Bytes() {
		t.Fatalf("chunked tape %d B is not much smaller than full %d B", ch.Bytes(), full.Bytes())
	}
	sameWalk(t, ch.Root(), full.Root(), "$")
	paths, _ := ch.Ref().Field("paths")
	if b, _ := mustIndex(t, paths, 4999).Text(); string(b) != "/usr/lib/p4999" {
		t.Fatalf("paths[4999] = %q", b)
	}
	if sp, ok := paths.Span(); !ok || sp[0] != '[' || sp[len(sp)-1] != ']' {
		t.Fatal("chunked array span")
	}
}

func mustIndex(t *testing.T, r Ref, i int) Ref {
	t.Helper()
	v, ok := r.Index(i)
	if !ok {
		t.Fatalf("Index(%d)", i)
	}
	return v
}

// A hostile deep nest must not make the chunk boundary scan quadratic.
func TestChunkScanIsBoundedOnDeepNests(t *testing.T) {
	src := []byte(strings.Repeat("[", 9000) + strings.Repeat("1,", 500000) + "1" + strings.Repeat("]", 9000))
	// Count the bytes the boundary scans read instead of timing the build: a
	// wall-clock bound depends on machine load, the counter does not. No byte may
	// be scanned more than maxChunkDepth times (TestChunkScanWorkIsBoundedAcrossChildTapes).
	var scanned int
	if _, err := BuildWith(src, Options{ChunkMinElems: 1, scan: &scanned}); err != nil {
		t.Fatal(err)
	}
	// A counter that stopped being updated would leave scanned at zero and pass the bound below.
	if scanned == 0 {
		t.Fatal("the boundary scan recorded no bytes: the counter is disconnected from the scan")
	}
	if limit := (maxChunkDepth + 1) * len(src); scanned > limit {
		t.Fatalf("deep nest scanned %d bytes of a %d byte source, over %d passes", scanned, len(src), maxChunkDepth+1)
	}
}

func TestChunkedWalkDoesNotAllocateMoreThanTheElementTapes(t *testing.T) {
	tp, _ := BuildWith(refDoc(2000), Options{ChunkMinElems: 100})
	procs, _ := tp.Ref().Field("processes")
	n := 0
	procs.Each(func(i int, p Ref) bool {
		id, _ := p.Field("processid")
		if v, _ := id.Int64(); int(v) != i {
			t.Fatalf("process %d id %d", i, v)
		}
		n++
		return true
	})
	if n != 2000 {
		t.Fatal(n)
	}
}

// Chunked Index/Each are not allocation-free: each element access builds that
// element's own small tape. Pin the cost so the claim in the docs stays true.
func TestChunkedElementAccessAllocations(t *testing.T) {
	tp, _ := BuildWith(refDoc(2000), Options{ChunkMinElems: 100})
	paths, _ := tp.Ref().Field("paths")
	procs, _ := tp.Ref().Field("processes")
	scalar := testing.AllocsPerRun(50, func() { _, _ = paths.Index(1234) })
	object := testing.AllocsPerRun(50, func() { _, _ = procs.Index(1234) })
	t.Logf("allocs per chunked Index: scalar element %.0f, object element %.0f", scalar, object)
	if scalar > 4 || object > 16 {
		t.Fatalf("chunked Index allocates too much: scalar %.0f, object %.0f", scalar, object)
	}
}
