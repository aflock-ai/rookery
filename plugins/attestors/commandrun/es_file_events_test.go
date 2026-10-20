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

package commandrun

import (
	"fmt"
	"slices"
	"testing"
)

// esLine decodes one eslogger-shaped record whose acting process is tok.
func esLine(t *testing.T, tok esToken, event string) *esMessage {
	t.Helper()
	m, err := decodeESMessage(fmt.Appendf(nil,
		`{"time":"t","process":{"audit_token":{"pid":%d,"pidversion":%d}},"event":{%s}}`, tok.PID, tok.Version, event))
	if err != nil {
		t.Fatalf("decode %s: %v", event, err)
	}
	return m
}

// esRootRecord returns the root's current record after the events.
func esRootRecord(t *testing.T, events ...string) (*ProcessInfo, *esState) {
	t.Helper()
	s := esLaunched()
	for _, e := range events {
		s.apply(esLine(t, esToken{100, 6}, e))
	}
	recs, _ := s.build()
	if len(recs) != 1 {
		t.Fatalf("records = %v", esRecs(s))
	}
	return &recs[0], s
}

func esWrites(info *ProcessInfo) []string {
	if info.FileOps == nil {
		return []string{}
	}
	out := make([]string, 0, len(info.FileOps.Writes))
	for _, w := range info.FileOps.Writes {
		out = append(out, w.Path)
	}
	return out
}

const (
	esRegularStat = `"stat":{"st_mode":33188}` // S_IFREG|0644
	esCharDevStat = `"stat":{"st_mode":8630}`  // S_IFCHR|0666, e.g. /dev/null
)

// A write is any open that can change the file (FWRITE, O_CREAT or O_TRUNC,
// the Linux backends' rule), a close the kernel marked modified or mapped
// writable, a create, or a link's new name. Only regular files are writes,
// and each path is one write per image.
func TestESFileWrites(t *testing.T) {
	info, _ := esRootRecord(t,
		// read only
		`"open":{"fflag":1,"file":{"path":"/src/a.c",`+esRegularStat+`}}`,
		// FREAD|FWRITE
		`"open":{"fflag":3,"file":{"path":"/out/rdwr.o",`+esRegularStat+`}}`,
		// FREAD|O_CREAT|O_TRUNC
		`"open":{"fflag":1537,"file":{"path":"/out/creat.o",`+esRegularStat+`}}`,
		// not a file
		`"open":{"fflag":2,"file":{"path":"/dev/null",`+esCharDevStat+`}}`,
		// same path again
		`"open":{"fflag":2,"file":{"path":"/out/rdwr.o",`+esRegularStat+`}}`,
		// written through write(2)
		`"close":{"modified":true,"target":{"path":"/out/closed.o",`+esRegularStat+`}}`,
		// written through a mapping
		`"close":{"was_mapped_writable":true,"target":{"path":"/out/mapped.o"}}`,
		// not written
		`"close":{"modified":false,"target":{"path":"/src/b.c",`+esRegularStat+`}}`,
		`"create":{"destination_type":1,"destination":{"new_path":{"dir":{"path":"/out"},"filename":"new.o","mode":420}}}`,
		// a directory
		`"create":{"destination_type":1,"destination":{"new_path":{"dir":{"path":"/out"},"filename":"sub","mode":16877}}}`,
		`"create":{"destination_type":0,"destination":{"existing_file":{"path":"/out/existing.o",`+esRegularStat+`}}}`,
		`"link":{"source":{"path":"/out/new.o"},"target_dir":{"path":"/out"},"target_filename":"alias.o"}`,
		// a link to a device is not an output
		`"link":{"source":{"path":"/dev/null",`+esCharDevStat+`},"target_dir":{"path":"/out"},"target_filename":"devlink"}`,
	)
	want := []string{"/out/rdwr.o", "/out/creat.o", "/out/closed.o", "/out/mapped.o", "/out/new.o", "/out/existing.o", "/out/alias.o"}
	if got := esWrites(info); !slices.Equal(got, want) {
		t.Errorf("writes = %v, want %v", got, want)
	}
}

func TestESFileMutationsAndConnects(t *testing.T) {
	info, s := esRootRecord(t,
		`"rename":{"source":{"path":"/out/a.tmp"},"destination_type":1,"destination":{"new_path":{"dir":{"path":"/out"},"filename":"a.o"}}}`,
		`"rename":{"source":{"path":"/out/b.tmp"},"destination_type":0,"destination":{"existing_file":{"path":"/out/b.o"}}}`,
		`"unlink":{"target":{"path":"/tmp/cc1.s"},"parent_dir":{"path":"/tmp"}}`,
		`"uipc_connect":{"file":{"path":"/var/run/mDNSResponder"},"domain":1,"type":1,"protocol":0}`,
		// names no path
		`"unlink":{"target":{}}`,
		// names no destination
		`"rename":{"source":{"path":"/out/c.tmp"}}`,
	)
	fo := info.FileOps
	if fo == nil || len(fo.Renames) != 2 || fo.Renames[0] != (FileRename{OldPath: "/out/a.tmp", NewPath: "/out/a.o", Timestamp: "t"}) ||
		fo.Renames[1].NewPath != "/out/b.o" {
		t.Fatalf("renames = %+v", fo)
	}
	if len(fo.Deletes) != 1 || fo.Deletes[0].Path != "/tmp/cc1.s" {
		t.Errorf("deletes = %+v", fo.Deletes)
	}
	if info.Network == nil || len(info.Network.Connections) != 1 ||
		info.Network.Connections[0] != (NetworkConnection{Syscall: "connect", Family: "AF_UNIX", Address: "/var/run/mDNSResponder", FD: FDNotObservable, Timestamp: "t"}) {
		t.Errorf("network = %+v", info.Network)
	}
	if _, n := s.build(); n.UnixSocketConnects != 1 || n.MalformedEvents != 2 {
		t.Errorf("unix connects = %d (want 1), malformed = %d (want 2)", n.UnixSocketConnects, n.MalformedEvents)
	}
}

// A path whose location is unknown (a new name with no directory, a relative
// path, a name that is not one component) is malformed: counted, never
// recorded as a write, rename, delete, connect or exec image.
func TestESFileUnplaceablePathsAreMalformed(t *testing.T) {
	events := []string{
		`"create":{"destination":{"new_path":{"dir":{"path":""},"filename":"a.o"}}}`,
		`"create":{"destination":{"new_path":{"dir":{"path":"/out"},"filename":"../etc/x"}}}`,
		`"create":{"destination":{"new_path":{"dir":{"path":"/out"},"filename":".."}}}`,
		`"link":{"source":{"path":"/out/a.o"},"target_dir":{"path":""},"target_filename":"b.o"}`,
		`"rename":{"source":{"path":"/out/a.tmp"},"destination":{"new_path":{"dir":{"path":""},"filename":"a.o"}}}`,
		`"rename":{"source":{"path":"a.tmp"},"destination":{"existing_file":{"path":"/out/a.o"}}}`,
		`"open":{"fflag":2,"file":{"path":"out/rel.o"}}`,
		`"unlink":{"target":{"path":"tmp/x"}}`,
		`"uipc_connect":{"file":{"path":"sock"}}`,
	}
	info, s := esRootRecord(t, events...)
	if info.FileOps != nil || info.Network != nil {
		t.Errorf("an unplaceable path was recorded: fileOps=%+v network=%+v", info.FileOps, info.Network)
	}
	if _, n := s.build(); n.MalformedEvents != uint64(len(events)) || n.UnixSocketConnects != 0 {
		t.Errorf("malformed = %d (want %d), unix connects = %d", n.MalformedEvents, len(events), n.UnixSocketConnects)
	}
	s.apply(esExec(esToken{100, 6}, esTracer, esToken{100, 7}, "bin/relative"))
	if recs, _ := s.build(); recs[len(recs)-1].Program != "" {
		t.Errorf("a relative exec image was recorded as the program: %q", recs[len(recs)-1].Program)
	}
}

// A path the kernel cut names another file or none: it is never recorded as
// a write, rename, delete or connect, and each event counts once.
func TestESFileTruncatedPathsAreCountedNotRecorded(t *testing.T) {
	info, s := esRootRecord(t,
		`"open":{"fflag":2,"file":{"path":"/out/x","path_truncated":true}}`,
		`"close":{"modified":true,"target":{"path":"/out/x","path_truncated":true}}`,
		`"create":{"destination_type":1,"destination":{"new_path":{"dir":{"path":"/out","path_truncated":true},"filename":"y"}}}`,
		`"rename":{"source":{"path":"/a","path_truncated":true},"destination_type":0,"destination":{"existing_file":{"path":"/b","path_truncated":true}}}`,
		`"unlink":{"target":{"path":"/out/z","path_truncated":true},"parent_dir":{"path":"/out"}}`,
		`"link":{"source":{"path":"/a"},"target_dir":{"path":"/out","path_truncated":true},"target_filename":"l"}`,
		`"uipc_connect":{"file":{"path":"/var/run/s","path_truncated":true},"domain":1}`,
	)
	if info.FileOps != nil || info.Network != nil {
		t.Errorf("a truncated path was recorded: fileOps=%+v network=%+v", info.FileOps, info.Network)
	}
	if _, n := s.build(); n.PathsTruncated != 7 || n.UnixSocketConnects != 0 {
		t.Errorf("truncated = %d (want 7), unix connects = %d (want 0)", n.PathsTruncated, n.UnixSocketConnects)
	}
}

// File events land on the image that was running: before an exec on the
// inherited image (which is then kept), after it on the new one. A foreign
// process's file events are counted and never recorded.
func TestESFileEventsFollowTheImage(t *testing.T) {
	s := esLaunched()
	child, after := esToken{101, 7}, esToken{101, 8}
	s.apply(esFork(esToken{100, 6}, esTracer, child))
	s.apply(esLine(t, child, `"unlink":{"target":{"path":"/out/stale"}}`))
	s.apply(esExec(child, esToken{100, 6}, after, "/usr/bin/cc"))
	s.apply(esLine(t, after, `"close":{"modified":true,"target":{"path":"/out/a.o"}}`))
	s.apply(esLine(t, esToken{300, 1}, `"close":{"modified":true,"target":{"path":"/etc/foreign"}}`))
	recs, n := s.build()
	got := make([]string, 0, len(recs))
	for _, r := range recs {
		got = append(got, fmt.Sprintf("%d %s writes=%v deletes=%d", r.ProcessID, r.Program, esWrites(&r), esDeleteCount(&r)))
	}
	want := []string{"100 /bin/sh writes=[] deletes=0", "101 /bin/sh writes=[] deletes=1", "101 /usr/bin/cc writes=[/out/a.o] deletes=0"}
	if !slices.Equal(got, want) {
		t.Errorf("records = %v, want %v", got, want)
	}
	if n.ForeignEvents != 1 {
		t.Errorf("foreign = %d, want 1", n.ForeignEvents)
	}
}

func esDeleteCount(info *ProcessInfo) int {
	if info.FileOps == nil {
		return 0
	}
	return len(info.FileOps.Deletes)
}
