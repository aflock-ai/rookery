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
	"crypto"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// Slice 3 of #13428: reads and execs become hash jobs bound to the image
// that made them, and a result is refused when the bytes hashed are not the
// bytes the event saw.

func esDigest(hex string) cryptoutil.DigestSet {
	return cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: hex}
}

// esFullStat is a regular file's stat as an event carries it, with identity,
// size and ctime.
const esFullStat = `"stat":{"st_dev":16777220,"st_ino":4242,"st_mode":33188,"st_size":12,` +
	`"st_ctimespec":"2026-10-21T10:00:00.123456789Z"}`

// esStable is a hasher result for the job whose file did not move.
func esStable(hex string) esHashResult {
	return esHashResult{Status: esHashStable, Digest: esDigest(hex), IdentityMatched: true, ContentChecked: true}
}

// esJobsOf takes every queued job and keeps those of one kind: the launch's
// own exec of /bin/sh queues an exec job before any read.
func esJobsOf(s *esState, kind esHashKind) []esHashJob {
	var out []esHashJob
	for _, j := range s.takeJobs() {
		if j.kind == kind {
			out = append(out, j)
		}
	}
	return out
}

// esOnlyJob is the one read job queued (the one exec job for esHashExec).
func esOnlyJob(t *testing.T, s *esState, kind ...esHashKind) esHashJob {
	t.Helper()
	k := esHashRead
	if len(kind) > 0 {
		k = kind[0]
	}
	jobs := esJobsOf(s, k)
	if len(jobs) != 1 {
		t.Fatalf("jobs = %+v, want exactly one", jobs)
	}
	return jobs[0]
}

// A read open of a regular file is a job carrying the event's vnode identity;
// a write-only open, a non-regular file and a truncated path are not.
func TestESReadOpensBecomeHashJobs(t *testing.T) {
	_, s := esRootRecord(t,
		`"open":{"fflag":1,"file":{"path":"/src/a.c",`+esFullStat+`}}`,
		`"open":{"fflag":2,"file":{"path":"/out/w.o",`+esRegularStat+`}}`,
		`"open":{"fflag":1,"file":{"path":"/dev/null",`+esCharDevStat+`}}`,
		`"open":{"fflag":1,"file":{"path":"/src/cut","path_truncated":true}}`,
	)
	job := esOnlyJob(t, s)
	want := esHashJob{kind: esHashRead, path: "/src/a.c", dev: 16777220, ino: 4242, size: 12, regular: true, seq: 1,
		ctime: time.Date(2026, 10, 21, 10, 0, 0, 123456789, time.UTC)}
	job.rec = nil
	if job != want {
		t.Fatalf("job = %+v, want %+v", job, want)
	}
	if _, n := s.build(); n.ReadOpens != 1 {
		t.Errorf("ReadOpens = %d, want 1", n.ReadOpens)
	}
}

// The result reaches the image that opened the file, even when it lands
// after that process exec'd something else.
func TestESReadResultFollowsTheOpeningImage(t *testing.T) {
	s := esLaunched()
	sh := esToken{100, 6}
	s.apply(esLine(t, sh, `"open":{"fflag":1,"file":{"path":"/src/a.c",`+esFullStat+`}}`))
	read := esOnlyJob(t, s)
	s.apply(esExec(sh, esTracer, esToken{100, 7}, "/usr/bin/cc"))
	s.recordHash(read, esStable("aa"))
	recs, _ := s.build()
	if len(recs) != 2 || recs[0].Program != "/bin/sh" || recs[1].Program != "/usr/bin/cc" {
		t.Fatalf("records = %v", esRecs(s))
	}
	if d := recs[0].OpenedFiles["/src/a.c"]; !esDigestSetsEqual(d, esDigest("aa")) {
		t.Errorf("sh's material = %v, want aa", d)
	}
	if len(recs[1].OpenedFiles) != 0 {
		t.Errorf("cc got sh's read: %v", recs[1].OpenedFiles)
	}
}

// An inherited image that only read is kept, before and after its hash.
func TestESInheritedImageThatReadIsKept(t *testing.T) {
	s := esLaunched()
	child := esToken{101, 7}
	s.apply(esFork(esToken{100, 6}, esTracer, child))
	s.apply(esLine(t, child, `"open":{"fflag":1,"file":{"path":"/src/a.c",`+esFullStat+`}}`))
	s.apply(esExec(child, esToken{100, 6}, esToken{101, 8}, "/usr/bin/cc"))
	if got := esRecs(s); len(got) != 3 {
		t.Fatalf("records = %v, want the inherited reader kept", got)
	}
}

// Every way the bytes hashed can differ from the bytes the event saw is
// refused as an unhashed open; a digest the event cannot bind is suspect.
func TestESReadResultsAreBoundOrRefused(t *testing.T) {
	for _, tc := range []struct {
		name       string
		stat       string
		res        esHashResult
		material   bool
		gap        string
		suspect    string
		mismatched uint64
		changed    uint64
	}{
		{name: "stable", stat: esFullStat, res: esStable("aa"), material: true},
		{name: "replaced inode", stat: esFullStat,
			res: esHashResult{Status: esHashStable, Digest: esDigest("bb"), IdentityMatched: false, ContentChecked: true},
			gap: "not the inode the kernel reported", mismatched: 1},
		{name: "rewritten in place", stat: esFullStat,
			res: esHashResult{Status: esHashStable, Digest: esDigest("bb"), IdentityMatched: true, ContentChecked: true, ChangedSinceOpen: true},
			gap: "changed after the open", changed: 1},
		{name: "no identity on the event", stat: esRegularStat,
			res: esHashResult{Status: esHashStable, Digest: esDigest("aa")}, material: true, suspect: "no vnode identity"},
		{name: "no ctime on the event", stat: `"stat":{"st_dev":1,"st_ino":9,"st_mode":33188}`,
			res: esHashResult{Status: esHashStable, Digest: esDigest("aa"), IdentityMatched: true}, material: true, suspect: "no ctime"},
		{name: "removed", stat: esFullStat, res: esHashResult{Status: esHashMissing, Reason: "file removed before hash"},
			gap: "file removed before hash"},
		{name: "now a directory", stat: esFullStat, res: esHashResult{Status: esHashNonRegular, Reason: "not a regular file"},
			gap: "was not a regular file", mismatched: 1},
		{name: "stable status with no digest", stat: esFullStat, res: esHashResult{Status: esHashStable},
			gap: "returned no digest"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, s := esRootRecord(t, `"open":{"fflag":1,"file":{"path":"/src/a.c",`+tc.stat+`}}`)
			s.recordHash(esOnlyJob(t, s), tc.res)
			recs, n := s.build()
			info := recs[0]
			_, has := info.OpenedFiles["/src/a.c"]
			if has != tc.material {
				t.Errorf("material present = %v, want %v (%v)", has, tc.material, info.OpenedFiles)
			}
			gaps := info.UnhashedOpens
			switch {
			case tc.gap == "" && len(gaps) != 0:
				t.Errorf("unexpected gaps %v", gaps)
			case tc.gap != "" && (len(gaps) != 1 || gaps[0].Path != "/src/a.c" || !strings.Contains(gaps[0].Reason, tc.gap)):
				t.Errorf("gaps = %v, want one naming %q", gaps, tc.gap)
			}
			var suspects []string
			for _, e := range info.SyscallEvents {
				if strings.Contains(e.Detail, "TOCTOU-suspect") {
					suspects = append(suspects, e.Detail)
				}
			}
			switch {
			case tc.suspect == "" && len(suspects) != 0:
				t.Errorf("unexpected suspect events %v", suspects)
			case tc.suspect != "" && (len(suspects) != 1 || !strings.Contains(suspects[0], tc.suspect)):
				t.Errorf("suspect events = %v, want one naming %q", suspects, tc.suspect)
			}
			if n.ReadsIdentityMismatched != tc.mismatched || n.ReadsChangedSinceOpen != tc.changed {
				t.Errorf("mismatched=%d changed=%d, want %d %d", n.ReadsIdentityMismatched, n.ReadsChangedSinceOpen, tc.mismatched, tc.changed)
			}
		})
	}
}

// The material is chosen in stream order whatever order hashes finish in:
// the earliest stable read wins, and a later read of other bytes is a
// mutation event.
func TestESReadsSettleInStreamOrder(t *testing.T) {
	open := `"open":{"fflag":1,"file":{"path":"/src/a.c",` + esFullStat + `}}`
	for _, reverse := range []bool{false, true} {
		_, s := esRootRecord(t, open, open, open)
		jobs := esJobsOf(s, esHashRead)
		if len(jobs) != 3 {
			t.Fatalf("jobs = %d", len(jobs))
		}
		results := []esHashResult{
			{Status: esHashStable, Digest: esDigest("first")}, // no identity check: suspect
			esStable("second"),
			esStable("third"),
		}
		order := []int{0, 1, 2}
		if reverse {
			slices.Reverse(order)
		}
		for _, i := range order {
			job := jobs[i]
			if i == 0 {
				job.ino = 0
			}
			s.recordHash(job, results[i])
		}
		recs, _ := s.build()
		if d := recs[0].OpenedFiles["/src/a.c"]; !esDigestSetsEqual(d, esDigest("second")) {
			t.Errorf("reverse=%v: material = %v, want the earliest stable read", reverse, d)
		}
		var mutations int
		for _, e := range recs[0].SyscallEvents {
			if strings.Contains(e.Detail, "TOCTOU-mutation") {
				mutations++
			}
		}
		if mutations != 1 {
			t.Errorf("reverse=%v: mutation events = %d, want 1", reverse, mutations)
		}
	}
}

// The exec image's digest is bound under the label it earns, and an image
// whose path is another file by hash time gets no digest at all.
func TestESExecImageDigest(t *testing.T) {
	stat := &esStat{Dev: 1, Ino: 77, Mode: 0o100755, Size: 12, CTime: "2026-10-21T10:00:00Z"}
	for _, tc := range []struct {
		name      string
		stat      *esStat
		res       esHashResult
		digest    bool
		downgrade string
		unhashed  uint64
		replaced  uint64
	}{
		{name: "bound", stat: stat, res: esStable("aa"), digest: true, downgrade: ExeDigestDowngradeUnprotected},
		{name: "no stat", res: esHashResult{Status: esHashStable, Digest: esDigest("aa")}, digest: true,
			downgrade: ExeDigestDowngradeNotKernelBound},
		{name: "replaced", stat: stat, res: esHashResult{Status: esHashStable, Digest: esDigest("bb"), ContentChecked: true}, replaced: 1},
		{name: "rewritten", stat: stat, replaced: 1,
			res: esHashResult{Status: esHashStable, Digest: esDigest("bb"), IdentityMatched: true, ContentChecked: true, ChangedSinceOpen: true}},
		{name: "gone", stat: stat, res: esHashResult{Status: esHashMissing, Reason: "file removed before hash"}, unhashed: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newESState(esTracer)
			s.noteRoot(100, 0)
			s.apply(esFork(esTracer, esLaunchd, esToken{100, 5}))
			m := esExec(esToken{100, 5}, esTracer, esToken{100, 6}, "/usr/bin/cc")
			m.Event.Exec.Target.Executable.Stat = tc.stat
			s.apply(m)
			job := esOnlyJob(t, s, esHashExec)
			if job.kind != esHashExec || job.path != "/usr/bin/cc" {
				t.Fatalf("job = %+v", job)
			}
			s.recordHash(job, tc.res)
			recs, n := s.build()
			info := recs[len(recs)-1]
			if info.Program != "/usr/bin/cc" {
				t.Fatalf("program = %q", info.Program)
			}
			if got := info.ProgramDigest != nil; got != tc.digest {
				t.Errorf("program digest present = %v, want %v", got, tc.digest)
			}
			if tc.digest && (info.ExeDigestSource != ExeDigestSourcePathHash || info.ExeDigestDowngradeReason != tc.downgrade) {
				t.Errorf("label = %q/%q, want %q/%q", info.ExeDigestSource, info.ExeDigestDowngradeReason, ExeDigestSourcePathHash, tc.downgrade)
			}
			if !tc.digest && (info.ExeDigest != nil || info.ExeDigestSource != "") {
				t.Errorf("a refused image kept a digest: %+v", info)
			}
			if n.ImagesUnhashed != tc.unhashed || n.ImagesReplaced != tc.replaced {
				t.Errorf("unhashed=%d replaced=%d, want %d %d", n.ImagesUnhashed, n.ImagesReplaced, tc.unhashed, tc.replaced)
			}
		})
	}
}
