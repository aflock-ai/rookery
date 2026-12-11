// jade:ring local

package etw

// Event constructors the tree tests share.

func createIrp(pid uint32, fo, irp, t uint64, path string) Event {
	ev := create(pid, fo, t, path, dispOpen)
	ev.Irp = irp
	return ev
}

func opEnd(irp uint64, status uint32, t uint64) Event {
	return Event{Kind: KindFileOpEnd, Irp: irp, Status: status, Time: t}
}

func reqOn(kind Kind, pid uint32, fo, irp uint64, tid uint32, at uint64) Event {
	return Event{Kind: kind, PID: pid, FileObject: fo, Irp: irp, TID: tid, Time: at}
}

func endOn(irp uint64, tid uint32, status uint32, at uint64) Event {
	return Event{Kind: KindFileOpEnd, Irp: irp, TID: tid, Status: status, Time: at}
}

func createOn(pid uint32, fo, irp uint64, tid uint32, at uint64, path string) Event {
	ev := create(pid, fo, at, path, dispOpen)
	ev.Irp, ev.TID = irp, tid
	return ev
}
