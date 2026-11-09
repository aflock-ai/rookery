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
	"errors"
	"os"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// Hashing for the Endpoint Security backend (slice 3 of #13428). A hash job
// names one file for one process image, with the vnode identity the event
// carried; esHashPath digests it off the state machine's thread and says
// whether the bytes are still the ones the event saw. The state machine
// makes the jobs and files the results in the next slice; nothing runs the
// hasher until the live session (slice 6).

// esHashKind says what a hash job's digest is for.
type esHashKind int

const (
	esHashRead esHashKind = iota
	esHashExec
)

// esHashJob is one file to digest for one process image.
type esHashJob struct {
	kind esHashKind
	path string
	// rec is the record the result belongs to, fixed when the job is made: a
	// pointer, never a token lookup, because the token moves on the next exec
	// and a new record opens. A result that lands after either still reaches
	// the image that opened the file.
	rec *esRecord
	// The kernel's identity of the vnode the event named, and its size and
	// ctime then. ino is 0 when the event carried no stat; ctime is zero when
	// it carried no ctime.
	dev   int64
	ino   uint64
	size  int64
	ctime time.Time
	// regular is true when the event's stat named a regular file, so a path
	// that is something else by hash time was replaced.
	regular bool
	// buildWritten: the vnode was created and written in the tree before
	// this read (esState.queueRead), so an unhashed result is build-written.
	buildWritten bool
	// seq is the read's position in the stream. Hashes finish in any order;
	// the material is chosen by seq, so the signed record does not depend on
	// which one finished first.
	seq uint64
}

// esReadObs is one read's hashed result, held until build settles the
// material for its path from all of them in stream order.
type esReadObs struct {
	seq     uint64
	digest  cryptoutil.DigestSet
	suspect bool
	reason  string
}

type esHashStatus int

const (
	esHashStable esHashStatus = iota
	esHashSuspect
	esHashMissing
	esHashError
	esHashNonRegular
)

// esHashResult mirrors ebpf.HashResult, which is Linux-only.
type esHashResult struct {
	Status esHashStatus
	Digest cryptoutil.DigestSet
	Reason string
	// IdentityMatched: the descriptor's (dev, ino) equalled the job's.
	IdentityMatched bool
	// ContentChecked: the job carried the open-time ctime, so the
	// descriptor's size and ctime were compared with the job's.
	// ChangedSinceOpen: they differed, so the file was written in place
	// after the event and the digest is of the rewrite.
	ContentChecked   bool
	ChangedSinceOpen bool
}

// esJobFromStat fills the job's vnode identity from the event's stat. A stat
// with no inode carries no identity; a ctime that does not parse is no ctime.
func esJobFromStat(job *esHashJob, st *esStat) {
	if st == nil {
		return
	}
	job.regular = esRegular(st.Mode)
	job.dev, job.ino, job.size = st.Dev, st.Ino, st.Size
	if ct, err := time.Parse(time.RFC3339Nano, st.CTime); err == nil {
		job.ctime = ct
	}
}

// esHashPath digests the file a job names. It resolves the path once and
// brackets the read with fstats (digestOpenFileStat), which proves the file
// held still while THIS read ran. It then compares the descriptor with what
// the event carried: a different (dev, ino) is a replacement, and a size or
// ctime that moved is an in-place rewrite after the open. Either way the
// bytes hashed are not the bytes the event saw, and recordHash refuses them.
func esHashPath(job esHashJob, hashes []cryptoutil.DigestValue) esHashResult {
	f, err := openForHashing(job.path)
	if err != nil {
		if os.IsNotExist(err) {
			return esHashResult{Status: esHashMissing, Reason: "file removed before hash"}
		}
		return esHashResult{Status: esHashError, Reason: "open for hashing: " + err.Error()}
	}
	defer func() { _ = f.Close() }()
	digest, after, err := digestOpenFileStat(f, hashes, nil)
	if err != nil {
		if errors.Is(err, errNotRegularFile) {
			return esHashResult{Status: esHashNonRegular, Reason: "not a regular file"}
		}
		return esHashResult{Status: esHashError, Reason: err.Error()}
	}
	res := esHashResult{Status: esHashStable, Digest: digest}
	if job.ino == 0 {
		return res
	}
	id, ok := identityFromInfo(after)
	if !ok {
		return res
	}
	res.IdentityMatched = id.dev == uint64(job.dev) && id.ino == job.ino //nolint:gosec // G115: dev is a bit pattern
	if !job.ctime.IsZero() {
		res.ContentChecked = true
		res.ChangedSinceOpen = id.size != job.size || id.ctimeSec != job.ctime.Unix() ||
			id.ctimeNsec != int64(job.ctime.Nanosecond())
	}
	return res
}

// esDigestSetsEqual compares two digest sets by their name maps, so the state
// machine, built on every platform, does not need the Linux-only comparison.
func esDigestSetsEqual(a, b cryptoutil.DigestSet) bool {
	na, ea := a.ToNameMap()
	nb, eb := b.ToNameMap()
	if ea != nil || eb != nil || len(na) != len(nb) {
		return false
	}
	for k, v := range na {
		if nb[k] != v {
			return false
		}
	}
	return true
}
