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
	"slices"
	"testing"
)

// The shapes below are the ones the descendants client delivered for real
// builds on macOS 27.2 (docs/design/planned/macos-es-build-tracer.md §2.2).

const esDirStat = `"stat":{"st_mode":16877}` // S_IFDIR|0755

func esReadJobs(s *esState) []string {
	var out []string
	for _, j := range s.takeJobs() {
		if j.kind == esHashRead {
			out = append(out, j.path)
		}
	}
	return out
}

// cargo makes its final binary with clonefile(2) from target/release/deps,
// and copyfile may name an existing destination. Both are a write of the
// destination and a read of the source, whose path is the bytes' provenance.
// A directory clone (uv installing a package from its cache) names no file.
func TestESCloneAndCopyfile(t *testing.T) {
	info, s := esRootRecord(t,
		`"clone":{"source":{"path":"/w/target/release/deps/wc-f94e",`+esRegularStat+`},"target_dir":{"path":"/w/target/release"},"target_name":"wc"}`,
		`"copyfile":{"source":{"path":"/cache/a.whl",`+esRegularStat+`},"target_file":null,"target_dir":{"path":"/w/dist"},"target_name":"a.whl"}`,
		`"copyfile":{"source":{"path":"/cache/b.so",`+esRegularStat+`},"target_file":{"path":"/w/lib/b.so",`+esRegularStat+`},"target_dir":{"path":"/w/lib"},"target_name":"b.so"}`,
		`"clone":{"source":{"path":"/uv/archive-v0/rc3Q/hatchling",`+esDirStat+`},"target_dir":{"path":"/env/site-packages"},"target_name":"hatchling"}`,
	)
	if got, want := esWrites(info), []string{"/w/target/release/wc", "/w/dist/a.whl", "/w/lib/b.so"}; !slices.Equal(got, want) {
		t.Errorf("writes = %v, want %v", got, want)
	}
	if got, want := esReadJobs(s), []string{"/w/target/release/deps/wc-f94e", "/cache/a.whl", "/cache/b.so"}; !slices.Equal(got, want) {
		t.Errorf("source reads = %v, want %v", got, want)
	}
	if s.n.ClonesNotFiles != 1 || s.refusal() != nil {
		t.Errorf("ClonesNotFiles = %d, refusal %v", s.n.ClonesNotFiles, s.refusal())
	}
}

// truncate and write change their target; exchangedata changes both files.
// None of them is a write of a device.
func TestESTruncateWriteExchangedata(t *testing.T) {
	info, _ := esRootRecord(t,
		`"truncate":{"target":{"path":"/w/out.a",`+esRegularStat+`}}`,
		`"write":{"target":{"path":"/w/log.txt",`+esRegularStat+`}}`,
		`"write":{"target":{"path":"/dev/null",`+esCharDevStat+`}}`,
		`"exchangedata":{"file1":{"path":"/w/x",`+esRegularStat+`},"file2":{"path":"/w/y",`+esRegularStat+`}}`,
	)
	if got, want := esWrites(info), []string{"/w/out.a", "/w/log.txt", "/w/x", "/w/y"}; !slices.Equal(got, want) {
		t.Errorf("writes = %v, want %v", got, want)
	}
}

// Bytes that move by path alone (exchangedata, rename, link) with no open
// before them are still read where they land (Codex on #18081).
func TestESPathOnlyMovesReadTheirBytes(t *testing.T) {
	_, s := esRootRecord(t,
		`"exchangedata":{"file1":{"path":"/w/out.bin",`+esRegularStat+`},"file2":{"path":"/deps/lib.a",`+esRegularStat+`}}`,
		`"rename":{"source":{"path":"/deps/vendored.so",`+esRegularStat+`},"destination_type":1,"destination":{"new_path":{"dir":{"path":"/w/out"},"filename":"vendored.so"}}}`,
		`"link":{"source":{"path":"/deps/z.a",`+esRegularStat+`},"target_dir":{"path":"/w/out"},"target_filename":"z.a"}`,
	)
	if got, want := esReadJobs(s), []string{"/w/out.bin", "/deps/lib.a", "/w/out/vendored.so", "/w/out/z.a"}; !slices.Equal(got, want) {
		t.Errorf("reads = %v, want %v", got, want)
	}
}

func TestESXPCConnectsCounted(t *testing.T) {
	_, s := esRootRecord(t,
		`"xpc_connect":{"service_name":"com.apple.logd","service_domain_type":1}`,
		`"xpc_connect":{"service_name":"com.apple.logd","service_domain_type":1}`,
		`"xpc_connect":{"service_name":"com.apple.cfprefsd.agent","service_domain_type":2}`,
	)
	if got := s.n.XPCConnects; got["com.apple.logd"] != 2 || got["com.apple.cfprefsd.agent"] != 1 || len(got) != 2 {
		t.Errorf("XPCConnects = %v", got)
	}
}

// A kind the state machine cannot read is not skipped: it may be the clone
// that made a product, so the run is refused.
func TestESUnreadKindRefuses(t *testing.T) {
	s := esLaunched()
	s.apply(esLine(t, esToken{100, 6}, `"mprotect":{}`))
	if !esRefusedFor(s, "of a kind this cilock does not read") {
		t.Fatalf("refusal = %v", s.refusal())
	}
}

// The kernel closes close-on-exec descriptors after NOTIFY_EXEC, under the
// pre-exec token (cargo's .package-cache-mutate, measured). Those closes are
// the old image's: a modified one is its write. Any other event under the
// retired token is still foreign.
func TestESCloseAfterExecIsTheOldImages(t *testing.T) {
	s := esLaunched() // the root forked as {100,5} and exec'd as {100,6}
	s.apply(esLine(t, esToken{100, 5}, `"close":{"modified":true,"target":{"path":"/home/.cargo/.package-cache-mutate",`+esRegularStat+`}}`))
	s.apply(esLine(t, esToken{100, 5}, `"open":{"fflag":1,"file":{"path":"/etc/hosts",`+esRegularStat+`}}`))
	recs, n := s.build()
	if n.PostExecCloses != 1 || n.ForeignEvents != 1 {
		t.Fatalf("PostExecCloses = %d, ForeignEvents = %d, want 1 and 1", n.PostExecCloses, n.ForeignEvents)
	}
	if len(recs) != 2 || recs[0].ProcessID != 100 || !slices.Equal(esWrites(&recs[0]), []string{"/home/.cargo/.package-cache-mutate"}) ||
		len(esWrites(&recs[1])) != 0 {
		t.Fatalf("records = %v; the inherited image must carry the write and the exec'd one none", esRecs(s))
	}
}
