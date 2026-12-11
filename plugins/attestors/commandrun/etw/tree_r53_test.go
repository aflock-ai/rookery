// jade:ring local

package etw

import "testing"

// Renaming a directory (or setting its information) is not writing a file: a directory the build
// opened with FILE_DIRECTORY_FILE never counts as a write attempt, whichever operation the
// operation log holds for it (review round 52).
func TestTreeDirectoryRenameIsNotAFileWriteAttempt(t *testing.T) {
	for _, kind := range []Kind{KindFileRename, KindFileSetInfo, KindFileDelete, KindFileWrite} {
		tr := NewTree(Options{Window: 3 * sec, HeldCap: 100})
		tr.SetRoot(100)
		tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
		c := createIrp(100, 0x10, 0xa1, 20, `C:\staging`)
		c.CreateOptions = 1<<24 | 1 // FILE_OPEN, FILE_DIRECTORY_FILE
		tr.Ingest(c)
		tr.Ingest(opEnd(0xa1, 0, 21))
		tr.Ingest(fileOp(kind, 100, 0x10, 30))
		tr.Ingest(fileOp(KindFileClose, 100, 0x10, 40))
		o, ok := openOf(find(t, tr.Finish(), 100), `C:\staging`)
		if !ok || o.WriteAttempted || o.Wrote {
			t.Errorf("kind %v on a directory signed as a file write: %+v (ok=%v)", kind, o, ok)
		}
	}
}

// A worker's stop and the start of an unrelated process that reuses its pid can both be lost. The
// tree then has one incarnation of the pid and no way to tell whose open it is, so after a loss a
// descendant's opens are not attributed to it; the root's pid cannot be reused while cilock holds
// the root (review round 52).
func TestTreeWithholdsADescendantsOpensAfterALoss(t *testing.T) {
	build := func(loss bool, refusal bool) Result {
		tr := NewTree(Options{Window: 3 * sec, HeldCap: 100})
		tr.SetRoot(100)
		tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
		tr.Ingest(start(101, 100, 6, "w.exe", "w", true))
		own := createIrp(101, 0x20, 0xb1, 20, `C:\worker\own`)
		tr.Ingest(own)
		tr.Ingest(opEnd(0xb1, 0, 21))
		tr.Ingest(fileOp(KindFileClose, 101, 0x20, 25))
		// the worker's stop is lost; an unrelated process reuses pid 101 and its start is lost too
		stranger := createIrp(101, 0x21, 0xb2, 300, `C:\stranger\secret`)
		tr.Ingest(stranger)
		tr.Ingest(opEnd(0xb2, 0, 301))
		tr.Ingest(fileOp(KindFileClose, 101, 0x21, 310))
		tr.Ingest(Event{Kind: KindProcStop, PID: 101, Time: 400}) // the stranger's stop, not the worker's
		rootOpen := createIrp(100, 0x30, 0xb3, 50, `C:\root\file`)
		tr.Ingest(rootOpen)
		tr.Ingest(opEnd(0xb3, 0, 51))
		tr.Ingest(fileOp(KindFileClose, 100, 0x30, 60))
		if loss {
			tr.NoteSessionLoss()
		}
		if refusal {
			tr.NoteUndecodable() // the lost records were refused by the decoder, not reported lost by the session
		}
		return tr.Finish()
	}
	// without a loss the worker's opens stay, as before
	if _, ok := openOf(find(t, build(false, false), 101), `C:\stranger\secret`); !ok {
		t.Fatal("without a loss the tree no longer lists the pid's opens")
	}
	for name, r := range map[string]Result{"session loss": build(true, false), "decode refusal": build(false, true)} {
		checkWithheld(t, name, r)
	}
}

func checkWithheld(t *testing.T, name string, r Result) {
	t.Helper()
	w := find(t, r, 101)
	if o, ok := openOf(w, `C:\stranger\secret`); ok {
		t.Errorf("%s: an unrelated process's open was attributed to the worker: %+v", name, o)
	}
	if o, ok := openOf(w, `C:\worker\own`); ok {
		t.Errorf("%s: a descendant's open was attributed, when its identity cannot be established: %+v", name, o)
	}
	if _, ok := openOf(find(t, r, 100), `C:\root\file`); !ok {
		t.Errorf("%s: the root's own open was withheld: the root's pid cannot be reused while cilock holds it", name)
	}
	if r.Stats.UnlinkedEvents == 0 {
		t.Errorf("%s: the withheld opens were not counted as unattributed", name)
	}
}

// The CreateNewFile companion of a directory create is no file write either, whatever order its
// create, the companion, an operation on the directory and the close arrive in (review round 53).
func TestTreeDirectoryCreateNewCompanionIsNoFileWriteInAnyOrder(t *testing.T) {
	c := createIrp(100, 0x10, 0xa1, 20, `C:\newdir`)
	c.CreateOptions = 2<<24 | 1 // FILE_CREATE, FILE_DIRECTORY_FILE
	units := []dUnit{
		{"create", []Event{c, opEnd(0xa1, 0, 21)}},
		{"note", []Event{{Kind: KindFileCreate, PID: 100, Time: 22, FileObject: 0x10, Path: `C:\newdir`, New: true}}},
		{"rename", []Event{fileOp(KindFileRename, 100, 0x10, 25)}},
		{"close", []Event{fileOp(KindFileClose, 100, 0x10, 30)}},
	}
	orders, bad := 0, 0
	permutations(units, func(order []dUnit) {
		orders++
		tr := NewTree(Options{Window: 3 * sec, HeldCap: 100})
		tr.SetRoot(100)
		tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
		for _, u := range order {
			for _, e := range u.events {
				tr.Ingest(e)
			}
		}
		if o, ok := openOf(find(t, tr.Finish(), 100), `C:\newdir`); ok && (o.Wrote || o.WriteAttempted) {
			bad++
		}
	})
	if bad > 0 {
		t.Errorf("%d of %d orders signed a directory create as a file write", bad, orders)
	}
}
