// jade:ring local
package etw

import "testing"

// A compiler probes a missing header and then opens the real one on the same
// thread and a reused IRP, and the probe's failure shares its timestamp with the
// real create: neither is confirmed, the real one is not marked failed (and so
// not dropped), and both are listed.
func TestTreeTimestampTieLeavesBothAttemptsUnconfirmedAndListed(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	tr.Ingest(createIrp(100, 0x1, 0xaa, 20, `C:\inc\missing.h`))
	tr.Ingest(opEnd(0xaa, 0xC0000034, 30)) // the probe fails
	tr.Ingest(createIrp(100, 0x2, 0xaa, 30, `C:\inc\real.h`))
	tr.Ingest(fileOp(KindFileRead, 100, 0x2, 35))
	tr.Ingest(fileOp(KindFileClose, 100, 0x2, 40))
	r := tr.Finish()
	k := find(t, r, 100)
	probe, okp := openOf(k, `C:\inc\missing.h`)
	real, okr := openOf(k, `C:\inc\real.h`)
	if !okp || !okr {
		t.Fatalf("an attempt was dropped: probe %v real %v (opens %+v)", okp, okr, k.Opens)
	}
	if probe.ConfirmedRead || real.ConfirmedRead || !real.Unconfirmed {
		t.Fatalf("probe %+v real %+v: neither may be confirmed, the real one stays an unconfirmed attempt", probe, real)
	}
	if r.Stats.UnconfirmedBy["timestamp-tie"] < 1 {
		t.Fatalf("stats %+v", r.Stats)
	}
}

// A completion at the very instant of a create, with no request waiting before it, may
// be the completion of one whose start this tree no longer holds, so the create is not
// confirmed by it: it stays unconfirmed (timestamp-tie), and is counted, not signed.
func TestTreeCompletionAtTheInstantOfACreateIsNotItsOwn(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	tr.Ingest(createIrp(100, 0x1, 0xaa, 20, `C:\tie`))
	tr.Ingest(opEnd(0xaa, 0, 20))
	r := tr.Finish()
	if r.Stats.OpensUnconfirmed != 1 || r.Stats.UnconfirmedBy["timestamp-tie"] != 1 {
		t.Fatalf("stats %+v", r.Stats)
	}
	if o, ok := openOf(find(t, r, 100), `C:\tie`); !ok || o.Confirmed {
		t.Fatalf("open %+v", o)
	}
	// a tick later it is its own
	tr = newTree()
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	tr.Ingest(createIrp(100, 0x1, 0xaa, 20, `C:\tie`))
	tr.Ingest(opEnd(0xaa, 0, 21))
	if r := tr.Finish(); r.Stats.OpensUnconfirmed != 0 {
		t.Fatalf("stats %+v", r.Stats)
	}
}
