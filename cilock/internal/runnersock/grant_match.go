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

package runnersock

import (
	"cmp"
	"path"
	"slices"

	ne "github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// The builder grant's half of hardening (cilockd-builder-grant-p2.md G6). A grant never outvotes a rule: the node
// and job rules (rules.go) are named first, and the grant's reasons follow.

// reasonJobUnverified is on every job_begin answer until cilockd asks GitLab for the job (S7, L3 doc §6.5): the
// runner id and the ref are the runner's claim until GitLab confirms them, so no job is hardened on them yet.
const reasonJobUnverified = "runner-job-unverified: GitLab has not confirmed this job's runner and ref (P6)"

const ciGitLab = "gitlab"

// grant is the node's grant, or false and why there is none.
func (s *Jobs) grant() (ne.NodeBuilderGrant, bool, string) {
	if s.Grant == nil {
		return ne.NodeBuilderGrant{}, false, reasonNoGrant
	}
	st, ok, why := s.Grant()
	if !ok {
		return ne.NodeBuilderGrant{}, false, cmp.Or(why, reasonNoGrant)
	}
	return st.Predicate, true, ""
}

// helloGrant is G6 at runner_hello: a grant for GitLab whose runner_config_sha256 is this configuration's digest and
// whose runner_ids hold every runner the unit serves.
func (s *Jobs) helloGrant(digest string, cfg ne.RunnerConfig) []string {
	g, ok, why := s.grant()
	if !ok {
		return []string{why}
	}
	var out []string
	if g.CIKind != ciGitLab {
		out = append(out, "runner-grant: the grant is for ci_kind "+g.CIKind)
	}
	if digest != g.RunnerConfigSHA256 {
		out = append(out, "runner-grant: the configuration digest is not the grant's runner_config_sha256")
	}
	for _, r := range cfg.Runners {
		if !slices.Contains(g.RunnerIDs, r.ID) {
			out = append(out, "runner-grant: runner "+r.ID+" is not in the grant")
		}
	}
	return out
}

// matchJob is G6 at job_begin, under s.mu: the last runner_hello was hardened under this grant's configuration
// digest and served the job's runner, the job's runner is granted, and its full ref matches the grant's ref
// allowlist (path.Match on full refs, so refs/tags/v* never matches a branch). Then reasonJobUnverified, until S7.
func (s *Jobs) matchJob(m *ne.JobBegin) []string {
	g, ok, why := s.grant()
	if !ok {
		return []string{why}
	}
	var out []string
	if !s.helloCovered(g) {
		out = append(out, "runner-grant: no runner_hello was hardened under this grant")
	} else if slices.Contains(g.RunnerIDs, m.RunnerID) && !slices.Contains(s.helloRunners, m.RunnerID) {
		out = append(out, "runner-grant: runner "+m.RunnerID+" was not in the hardened runner_hello")
	}
	if m.CI != ciGitLab || g.CIKind != ciGitLab {
		out = append(out, "runner-grant: the grant is for ci_kind "+g.CIKind+", the job for "+m.CI)
	}
	if !slices.Contains(g.RunnerIDs, m.RunnerID) {
		out = append(out, "runner-grant: runner "+m.RunnerID+" is not in the grant")
	}
	if ref, ok := fullRef(m.Job); !ok {
		out = append(out, "runner-ref: ref "+m.Job.Ref+" names neither a branch nor a tag")
	} else if !refAllowed(g.RefAllowlist, ref) {
		out = append(out, "runner-ref: "+ref+" is not on the grant's ref allowlist")
	}
	return append(out, reasonJobUnverified)
}

// helloCovered is whether the last hardened runner_hello still holds under g: its configuration digest is g's, and
// every runner it served is still granted. A grant replaced under the same digest can drop a runner; a fresh hello
// would then fail, so the cached one does not count either.
func (s *Jobs) helloCovered(g ne.NodeBuilderGrant) bool {
	if s.helloDigest == "" || s.helloDigest != g.RunnerConfigSHA256 {
		return false
	}
	for _, id := range s.helloRunners {
		if !slices.Contains(g.RunnerIDs, id) {
			return false
		}
	}
	return true
}

// fullRef spells the job's ref as a full ref under the namespace its ref_type names. GitLab sends the short name, so
// the namespace is always prefixed: a branch named "refs/tags/v1" is refs/heads/refs/tags/v1 and never matches a tag
// pattern. A ref_type and tag flag that do not agree on a branch or a tag is no ref the allowlist can admit.
func fullRef(j ne.JobFacts) (string, bool) {
	switch {
	case j.RefType == "tag" && j.Tag:
		return "refs/tags/" + j.Ref, true
	case j.RefType == "branch" && !j.Tag:
		return "refs/heads/" + j.Ref, true
	default:
		return "", false
	}
}

func refAllowed(allow []string, ref string) bool {
	for _, pattern := range allow {
		if ok, err := path.Match(pattern, ref); err == nil && ok {
			return true
		}
	}
	return false
}
