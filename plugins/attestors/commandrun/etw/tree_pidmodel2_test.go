// jade:ring local

package etw

import (
	"fmt"
	"strings"
	"testing"
)

// The pid-reuse model, extended (rounds 49 and 50 each found a hole in it): a create with a
// disposition that makes the file emits a separate CreateNewFile record, delivered independently of
// the create; and the start and stop of EVERY incarnation of the pid are delivered at any position,
// the first incarnation's start included. Nothing is lost, so the result is exact: each incarnation's
// created file is among its own opens, written, and nowhere else.
func pidModel2Units(a, b bool) []dUnit {
	us := []dUnit{
		{"startA", []Event{start(101, 100, 6, "a.exe", "a", true)}},
		{"stopA", []Event{{Kind: KindProcStop, PID: 101, Time: 110}}},
		{"startB", []Event{start(101, 100, 120, "b.exe", "b", true)}},
		{"stopB", []Event{{Kind: KindProcStop, PID: 101, Time: 200}}},
	}
	mk := func(name string, irp, at uint64, path string) []dUnit {
		c := createIrp(101, 0x10, irp, at, path)
		c.CreateOptions = 3 << 24 // FILE_OPEN_IF
		note := Event{Kind: KindFileCreate, PID: 101, Time: at + 2, FileObject: 0x10, Path: path, New: true}
		return []dUnit{{"create" + name, []Event{c, opEnd(irp, 0, at+1)}}, {"note" + name, []Event{note}}}
	}
	if a {
		us = append(us, mk("A", 0xa1, 100, `C:\a`)...)
	}
	if b {
		us = append(us, mk("B", 0xa2, 130, `C:\b`)...)
	}
	return us
}

func TestTreeDimensionPidReuseCreateNew(t *testing.T) {
	bad, orders := 0, 0
	first := ""
	for _, spec := range []struct{ a, b bool }{{true, true}, {false, true}, {true, false}} {
		permutations(pidModel2Units(spec.a, spec.b), func(order []dUnit) {
			orders++
			tr := NewTree(Options{Window: 3 * sec, HeldCap: 100})
			tr.SetRoot(100)
			tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
			names := make([]string, len(order))
			for i, u := range order {
				names[i] = u.name
				for _, e := range u.events {
					tr.Ingest(e)
				}
			}
			r := tr.Finish()
			// Liveness is exact too (round 51): each incarnation of the pid stopped once, at its own
			// time, whatever order the four lifecycle events arrived in; only the root never stopped,
			// so the survivor count is exactly 1.
			alive, stopOK := 0, 0
			for _, p := range r.Procs {
				if !p.Exited {
					alive++
				}
				switch {
				case p.PID == 101 && p.Start == 6 && p.Exited && p.Stop == 110,
					p.PID == 101 && p.Start == 120 && p.Exited && p.Stop == 200:
					stopOK++
				}
			}
			if alive != 1 || stopOK != 2 {
				bad++
				if first == "" {
					first = fmt.Sprintf("a=%v b=%v [%s]: %d processes alive (want 1), %d incarnations with their own stop (want 2)", spec.a, spec.b, strings.Join(names, " "), alive, stopOK)
				}
			}
			ownerOf := map[string]uint64{}
			wrote := map[string]bool{}
			for _, p := range r.Procs {
				for _, o := range p.Opens {
					ownerOf[o.Path] = p.Start
					wrote[o.Path] = o.Wrote
				}
			}
			check := func(path string, start uint64, want bool) {
				if !want {
					if _, ok := ownerOf[path]; ok {
						bad++
					}
					return
				}
				if ownerOf[path] != start || !wrote[path] {
					bad++
					if first == "" {
						first = fmt.Sprintf("a=%v b=%v [%s]: %s owner start %d (want %d) wrote=%v (stats %+v)", spec.a, spec.b, strings.Join(names, " "), path, ownerOf[path], start, wrote[path], r.Stats)
					}
				}
			}
			check(`C:\a`, 6, spec.a)
			check(`C:\b`, 120, spec.b)
		})
	}
	t.Logf("DIMENSION pid reuse with CreateNewFile and every lifecycle position: %d orders, %d wrong", orders, bad)
	if bad > 0 {
		t.Errorf("%s", first)
	}
}

// The same pid model with the process records themselves lost (review round 52): each subset of the
// four lifecycle events is dropped, the session reports a loss when any is, and every order of what
// remains is delivered. With a loss, nothing a descendant opened is attributed (its identity cannot be
// established: the stop or the start that told two processes apart may be the one that is gone); with
// none, the exact attribution of the model above holds. The root's opens are always kept.
func lostPidReuse(t *testing.T, masks []int) {
	bad, orders := 0, 0
	first := ""
	for _, sig := range []string{"session", "decode"} {
		for _, mask := range masks {
			all := pidModel2Units(true, true)
			var units []dUnit
			lostAny := false
			for i, u := range all {
				if i < 4 && mask&(1<<i) != 0 {
					lostAny = true
					continue
				}
				units = append(units, u)
			}
			// the root's own open, delivered with the rest
			rc := createIrp(100, 0x40, 0xc1, 60, `C:\root`)
			units = append(units, dUnit{"createR", []Event{rc, opEnd(0xc1, 0, 61)}})
			permutations(units, func(order []dUnit) {
				orders++
				tr := NewTree(Options{Window: 3 * sec, HeldCap: 100})
				tr.SetRoot(100)
				tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
				names := make([]string, len(order))
				for i, u := range order {
					names[i] = u.name
					for _, e := range u.events {
						tr.Ingest(e)
					}
				}
				if lostAny && sig == "session" {
					tr.NoteSessionLoss()
				}
				if lostAny && sig == "decode" {
					tr.NoteUndecodable() // the dropped records were refused by the decoder
				}
				r := tr.Finish()
				desc, root := 0, 0
				for _, p := range r.Procs {
					for _, o := range p.Opens {
						if p.PID == 100 && o.Path == `C:\root` {
							root++
						} else if p.PID != 100 {
							desc++
						}
					}
				}
				wrong := root != 1 || (lostAny && desc != 0)
				if !lostAny && desc != 2 {
					wrong = true
				}
				if wrong {
					bad++
					if first == "" {
						first = fmt.Sprintf("lost mask %04b [%s]: root opens %d (want 1), descendant opens %d (loss %v)", mask, strings.Join(names, " "), root, desc, lostAny)
					}
				}
			})
		}
	}
	t.Logf("DIMENSION pid reuse with the process records lost: %d orders, %d wrong", orders, bad)
	if bad > 0 {
		t.Errorf("%s", first)
	}
}

// The reviewer's scenario locally (the worker's stop and the unrelated process's start lost); the no-loss
// case is the model above, and the sweep over every subset of lost records runs nightly (review round 53).
func TestTreeDimensionLostPidReuseTheReviewedCase(t *testing.T) {
	lostPidReuse(t, []int{0b0110})
}
