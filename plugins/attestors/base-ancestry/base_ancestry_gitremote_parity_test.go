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

package baseancestry

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation/gitremote"
)

// parityRemotes is every remote form crossed with every authority shape and
// every path tail that has carried a defect in either attestor: query and
// fragment bytes (#9211's `repo#release.git`), at-signs, brackets, tokens,
// and the remote-helper and empty spellings.
func parityRemotes() []string {
	tails := []string{
		"acme/api.git",
		"repo#release.git",
		"repo?x=1.git",
		"acme/api.git?token=SECRET",
		"acme/api.git#frag",
		"a@b.git",
		"repo[1].git",
		"acme/ghs_SECRET.git",
		"",
	}
	var out []string
	for _, scheme := range []string{"https://", "http://", "ssh://", "git://", "file://"} {
		for _, auth := range []string{
			"github.com",
			"github.com:443",
			"git@github.com",
			"x-access-token:ghs_SECRET@github.com",
			"alice:pw@host.example",
			"[2001:db8::1]:2222",
			"",
		} {
			for _, tail := range tails {
				out = append(out, scheme+auth+"/"+tail)
			}
		}
	}
	for _, auth := range []string{"git@github.com", "github.com", "alice:pw@host.example", "git@[2001:db8::1]", "ghs_SECRET@github.com"} {
		for _, tail := range tails {
			out = append(out, auth+":"+tail)
		}
	}
	for _, dir := range []string{"/srv/git/", "./", "../", "/srv/alice:pw@host/"} {
		for _, tail := range tails {
			out = append(out, dir+tail)
		}
	}
	return append(out,
		"ext::git-remote-https https://u:tok@h/r.git",
		"git@host::path",
		"/srv/git/repo[1:2.git",
		"git@example.com:repo[1",
		"",
		"   ",
	)
}

// TestBaseAncestryRecordsWhatTheGitAttestorRecords holds the two attestors to
// one grammar (#9211). base-ancestry kept a forked copy of the git attestor's
// remote parser after #11014 moved that parser into attestation/gitremote, and
// the fork cut every remote at its first '?' or '#': the scp remote
// `git@example.com:repo#release.git` was signed as `git@example.com:repo`, a
// different repository. For every remote, the value base-ancestry records (or
// its refusal) must be exactly what gitremote.Record decides.
func TestBaseAncestryRecordsWhatTheGitAttestorRecords(t *testing.T) {
	remotes := parityRemotes()
	if len(remotes) < 400 {
		t.Fatalf("corpus has %d remotes; the cross product shrank", len(remotes))
	}
	for _, raw := range remotes {
		verdict, want, _ := gitremote.Record(raw)
		got, ok := sanitizeRemoteURL(raw)
		if ok != verdict.Recordable() || got != want {
			t.Errorf("sanitizeRemoteURL(%q) = %q, %v; gitremote.Record recorded %q, %v", raw, got, ok, want, verdict.Recordable())
		}
	}
}
