// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package changeapproval

import (
	"crypto"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// A policy binds a change-approval to a commit with commitSubject, so a verify
// seeded by the commit (--subjects sha1:<head>) finds the approval. The
// prefix is the attestor's own namespace, the same relation the git attestor
// uses. The engine side is tested in attestation/policy
// (TestChangeApprovalBindsThroughCommitSubject).
const approvalCommitSubject = Type + "/commithash:"

func TestSubjectsNameTheCommitUnderTheAttestorsOwnNamespace(t *testing.T) {
	a := New()
	a.HeadCommit = strings.Repeat("b", 40)
	a.ChangesDigest = strings.Repeat("c", 64)
	subj := a.Subjects()
	got := subj[approvalCommitSubject+a.HeadCommit]
	if got[cryptoutil.DigestValue{Hash: crypto.SHA1}] != a.HeadCommit {
		t.Fatalf("commithash-form subject missing or mislabelled: %v", subj)
	}
	for _, kept := range []string{"commitsha:" + a.HeadCommit, "changes:" + a.ChangesDigest} {
		if _, ok := subj[kept]; !ok {
			t.Fatalf("subject %q was dropped: %v", kept, subj)
		}
	}
	if err := cryptoutil.ValidateCommitSubjectPrefix(approvalCommitSubject); err != nil {
		t.Fatalf("the attestor's prefix is not a valid commitSubject: %v", err)
	}
}

func TestA256BitHeadHasNoCommitHashSubject(t *testing.T) {
	// commitSubject matches sha1 commit ids only.
	a := New()
	a.HeadCommit = strings.Repeat("e", 64)
	for name := range a.Subjects() {
		if strings.Contains(name, "/commithash:") {
			t.Fatalf("a sha256 head got %q", name)
		}
	}
}
