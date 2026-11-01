// jade:ring local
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

//go:build linux

package commandrun

import (
	"syscall"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// #12594: under eBPF a short-lived exec sometimes had no command line and
// the receipt reported no gap. The line was read from /proc/<pid>/cmdline
// after the event, and the process was gone. These pin the fix: the line
// comes from the event, a re-exec starts a new record, and a line the
// kernel could not read is a counted gap, never a blank.

// A pid above pid_max on any Linux (default 4194304): /proc has nothing
// for it, so anything recorded must have come from the event.
const execTestDeadPID = 4194303

// execEvent is a tracepoint exec event. Like the kernel's, it carries the
// identity of the image the exec opened: here the file at filename when the
// event is made, if there is one.
func execEvent(pid uint32, filename, comm string, argv string) *ebpf.ExecveEvent {
	ev := &ebpf.ExecveEvent{
		EventHeader: ebpf.EventHeader{PID: pid, TGID: pid, PPID: 1},
		Comm:        comm,
		Filename:    filename,
		Argv:        []byte(argv),
	}
	var st syscall.Stat_t
	if filename != "" && syscall.Stat(filename, &st) == nil {
		ev.ImageIno, ev.ImageDev, ev.ImageIDValid = st.Ino, st.Dev, true
	}
	return ev
}

func TestEBPFExec_CmdlineComesFromTheEventNotProc(t *testing.T) {
	pctx := newDigestTestContext(t)
	recordEBPFExecve(pctx, execEvent(execTestDeadPID, "/usr/local/go/pkg/tool/linux_amd64/asm", "asm",
		"/usr/local/go/pkg/tool/linux_amd64/asm\x00-p\x00runtime\x00-o\x00/tmp/go-build1/b2/x.o\x00"))
	pi := pctx.processes[execTestDeadPID]
	if pi == nil {
		t.Fatal("no record for the exec")
	}
	if want := "/usr/local/go/pkg/tool/linux_amd64/asm -p runtime -o /tmp/go-build1/b2/x.o"; pi.Cmdline != want {
		t.Fatalf("Cmdline = %q, want %q (from the event; /proc has nothing for this pid)", pi.Cmdline, want)
	}
	if pi.Comm != "asm" || pi.Program != "/usr/local/go/pkg/tool/linux_amd64/asm" || pi.ParentPID != 1 {
		t.Fatalf("comm/program/ppid not taken from the event: %+v", pi)
	}
	if pctx.execCmdlinesUnread != 0 || pctx.execCmdlinesTruncated != 0 {
		t.Fatalf("a readable argv was counted as a gap: unread=%d truncated=%d", pctx.execCmdlinesUnread, pctx.execCmdlinesTruncated)
	}
}

func TestEBPFExec_SecondExecOnAPidStartsANewRecord(t *testing.T) {
	pctx := newDigestTestContext(t)
	recordEBPFExecve(pctx, execEvent(execTestDeadPID, "/bin/sh", "sh", "/bin/sh\x00-c\x00git-upload-pack /srv/origin\x00"))
	recordEBPFExecve(pctx, execEvent(execTestDeadPID, "/usr/bin/git-upload-pack", "git-upload-pack", "git-upload-pack\x00/srv/origin\x00"))
	if len(pctx.replaced) != 1 {
		t.Fatalf("%d replaced records, want 1: sh exec'd git-upload-pack on the same pid", len(pctx.replaced))
	}
	if got := pctx.replaced[0].Cmdline; got != "/bin/sh -c git-upload-pack /srv/origin" {
		t.Fatalf("replaced record Cmdline = %q, want the shell's line", got)
	}
	cur := pctx.processes[execTestDeadPID]
	if cur.Cmdline != "git-upload-pack /srv/origin" || cur.Comm != "git-upload-pack" {
		t.Fatalf("current record = %+v, want git-upload-pack's line and comm", cur)
	}
	if len(pctx.procInfoArray()) != 2 {
		t.Fatalf("procInfoArray has %d records, want both images", len(pctx.procInfoArray()))
	}
}

func TestEBPFExec_UnreadOrTruncatedArgvIsACountedGap(t *testing.T) {
	pctx := newDigestTestContext(t)
	unread := execEvent(execTestDeadPID, "/bin/true", "true", "")
	unread.ArgvUnread = true
	recordEBPFExecve(pctx, unread)
	if got := pctx.processes[execTestDeadPID].Cmdline; got != "" {
		t.Fatalf("Cmdline = %q for an unread argv; a guess is worse than a gap", got)
	}
	if pctx.execCmdlinesUnread != 1 {
		t.Fatalf("execCmdlinesUnread = %d, want 1", pctx.execCmdlinesUnread)
	}

	trunc := execEvent(execTestDeadPID+1, "/usr/bin/gcc", "gcc", "gcc\x00-c\x00a.c\x00-o\x00a.o\x00-I/very/long")
	trunc.ArgvTruncated = true
	recordEBPFExecve(pctx, trunc)
	if got := pctx.processes[execTestDeadPID+1].Cmdline; got != "gcc -c a.c -o a.o -I/very/long" {
		t.Fatalf("Cmdline = %q; a truncated argv keeps what was read", got)
	}
	if pctx.execCmdlinesTruncated != 1 {
		t.Fatalf("execCmdlinesTruncated = %d, want 1", pctx.execCmdlinesTruncated)
	}
}

func TestDeriveTraceCoverage_ExecCmdlineGaps(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{ExecCmdlinesUnread: 2, ExecCmdlinesTruncated: 1},
	})
	if c.Complete {
		t.Fatal("coverage is complete with command lines missing")
	}
	kinds := gapKinds(c)
	if g, ok := kinds[GapExecCmdlinesUnread]; !ok || g.Count != 2 {
		t.Fatalf("gap %s = %+v, want count 2", GapExecCmdlinesUnread, g)
	}
	if g, ok := kinds[GapExecCmdlinesTruncated]; !ok || g.Count != 1 {
		t.Fatalf("gap %s = %+v, want count 1", GapExecCmdlinesTruncated, g)
	}
	clean := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF, Fanotify: fanotifyOutcome{State: fanotifyActive}})
	cleanKinds := gapKinds(clean)
	for _, k := range []string{GapExecCmdlinesUnread, GapExecCmdlinesTruncated} {
		if _, ok := cleanKinds[k]; ok {
			t.Fatalf("zero counts produced gap %s: %+v", k, clean.Gaps)
		}
	}
}
