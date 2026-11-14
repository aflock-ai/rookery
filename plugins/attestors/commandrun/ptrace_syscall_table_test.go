// jade:ring local
// Copyright 2026 The Rookery Contributors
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

package commandrun

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
	"testing"
)

// A mutation the ptrace handlers do not record must be named in the
// syscalls-untraced gap a receipt carries, not left to a reader who knows the
// handler set. The gap text is generated from the table, so this holds by
// construction; the test pins that nobody reverts it to a hand-written string.
func TestPtraceUntracedGapNamesUnrecordedMutations(t *testing.T) {
	if len(ptraceUnrecordedMutations) == 0 {
		t.Fatal("ptraceUnrecordedMutations is empty: the gap would claim nothing about truncate, mkdir, chown and the rest")
	}
	cov := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendPtrace})
	g, ok := gapKinds(cov)[GapSyscallsUntraced]
	if !ok {
		t.Fatalf("a ptrace trace carries no %s gap: %+v", GapSyscallsUntraced, cov.Gaps)
	}
	for _, m := range ptraceUnrecordedMutations {
		if m.Reason == "" {
			t.Errorf("%s is listed without a reason", m.Name)
		}
		if !strings.Contains(g.Detail, m.Name) {
			t.Errorf("the %s gap does not name %s: %q", GapSyscallsUntraced, m.Name, g.Detail)
		}
	}
	// The mutations the brief called out by name, so a deletion from the table
	// fails here and not only in review. process_vm_writev left the list when
	// it got a handler (#18055): into a process outside the trace it is the
	// memory-cross-process gap, and into one of the build it can only reach a
	// file through a shared mapping of a descriptor open for writing, which
	// that process's mmap recorded whatever its prot (handleMapExit).
	for _, want := range []string{"truncate", "ftruncate", "fallocate", "symlink", "mknod",
		"utimensat", "setxattr", "chown", "FICLONE"} {
		if !strings.Contains(g.Detail, want) {
			t.Errorf("the %s gap does not name %s: %q", GapSyscallsUntraced, want, g.Detail)
		}
	}
}

// caseNames returns the syscall names of every case in handleSyscall's switch:
// unix.SYS_FOO is "foo" and an arch alias sysFoo (tracing_linux_<arch>.go) is
// "foo". The names are the arch-neutral ones the table uses.
// mkdir and mkdirat are recorded (DirCreate), so they are no gap.
func TestPtraceRecordsMkdir(t *testing.T) {
	cases := handleSyscallCaseNames(t)
	for _, n := range []string{"mkdir", "mkdirat"} {
		if !cases[n] {
			t.Errorf("handleSyscall has no case for %s", n)
		}
	}
}

func handleSyscallCaseNames(t *testing.T) map[string]bool {
	t.Helper()
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, "tracing_linux.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	found := false
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Name.Name != "handleSyscall" {
			continue
		}
		found = true
		// The one top-level switch of the function body; inner switches are
		// about something else (a connect family, an mmap flag).
		for _, st := range fd.Body.List {
			sw, ok := st.(*ast.SwitchStmt)
			if !ok {
				continue
			}
			for _, s := range sw.Body.List {
				for _, e := range s.(*ast.CaseClause).List {
					switch x := e.(type) {
					case *ast.SelectorExpr:
						if id, ok := x.X.(*ast.Ident); ok && id.Name == "unix" && strings.HasPrefix(x.Sel.Name, "SYS_") {
							got[strings.ToLower(strings.TrimPrefix(x.Sel.Name, "SYS_"))] = true
							continue
						}
						t.Fatalf("handleSyscall case %v is not unix.SYS_*; teach this test about it", x.Sel.Name)
					case *ast.Ident:
						if !strings.HasPrefix(x.Name, "sys") {
							t.Fatalf("handleSyscall case %s is not sysXxx; teach this test about it", x.Name)
						}
						got[strings.ToLower(strings.TrimPrefix(x.Name, "sys"))] = true
					default:
						t.Fatalf("handleSyscall case of unexpected form %T; teach this test about it", e)
					}
				}
			}
		}
	}
	if !found || len(got) == 0 {
		t.Fatal("did not find handleSyscall's cases in tracing_linux.go")
	}
	return got
}

// The recorded list is the handler set, in both directions: a case added to
// handleSyscall without a table entry would be claimed unrecorded or unmentioned,
// and an entry without a case would claim a record nothing makes. The unrecorded
// list must not intersect it, or one syscall would be both recorded and a gap.
func TestPtraceSyscallTableMatchesHandleSyscall(t *testing.T) {
	cases := handleSyscallCaseNames(t)
	table := map[string]bool{}
	for _, n := range ptraceRecordedSyscalls {
		if table[n] {
			t.Errorf("ptraceRecordedSyscalls lists %s twice", n)
		}
		table[n] = true
	}
	var missing, extra []string
	for n := range cases {
		if !table[n] {
			missing = append(missing, n)
		}
	}
	for n := range table {
		if !cases[n] {
			extra = append(extra, n)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 {
		t.Errorf("handleSyscall has cases the table does not list as recorded: %v", missing)
	}
	if len(extra) > 0 {
		t.Errorf("the table lists recorded syscalls handleSyscall has no case for: %v", extra)
	}
	for _, m := range ptraceUnrecordedMutations {
		for _, n := range strings.FieldsFunc(m.Name, func(r rune) bool { return r == '/' || r == ' ' }) {
			if table[n] || cases[n] {
				t.Errorf("%s is listed as an unrecorded mutation but handleSyscall records it", n)
			}
		}
	}
}
