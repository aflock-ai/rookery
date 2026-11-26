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

package git

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/gitchanges"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/storer"
	"github.com/invopop/jsonschema"
)

// The git-changes attestor records which paths the commit changed, as a proof
// the verifier recomputes (attestation/gitchanges, and
// docs/design/planned/proof-carrying-changes.md). It is the sibling of the git
// attestor, not a new version of it: the git/v0.1 predicate is read on every
// evaluation and an unknown version of it fails closed.
//
// Nothing it records is trusted. Every field is a claim the verifier checks
// against the pushed commit, a base the forge picks, and the hashes of the
// trees, so a wrong claim makes the push's observation incomplete and applies
// every review class; it is never a way to hide a change.

// There is no detector file: detection plans an attestor from what a command
// does, and the proof is requested by name (-a git-changes) in the
// push-metadata step. TestDetectionNeverFiresGitChanges pins that.

const (
	ChangesName    = gitchanges.Name
	ChangesType    = gitchanges.Type
	ChangesRunType = attestation.PreMaterialRunType

	targetRefOption   = "target-ref"
	embedTreesOption  = "embed-head-trees"
	changesDefaultRef = "origin"
)

// Reasons the minter signs an incomplete attestation. A closed set: the field
// is signed and read by the platform, so it never carries repository text.
const (
	incompleteShallow    = "shallow"
	incompleteBase       = "base_unresolved"
	incompleteTarget     = "target_unresolved"
	incompleteTreeRead   = "tree_unreadable"
	incompleteNoGit      = "git_unavailable"
	incompleteUnbornRepo = "no_commit"
)

var _ attestation.Attestor = (*ChangesAttestor)(nil)

func init() {
	attestation.RegisterAttestation(ChangesName, ChangesType, ChangesRunType,
		func() attestation.Attestor { return NewChanges() },
		registry.StringConfigOption(targetRefOption,
			"Branch the push will land on, e.g. main or origin/main. The base is the merge-base of HEAD and this branch's tip as the clone last fetched it. If empty: origin's default branch.",
			"",
			func(a attestation.Attestor, val string) (attestation.Attestor, error) {
				att, ok := a.(*ChangesAttestor)
				if !ok {
					return a, fmt.Errorf("unexpected attestor type: %T is not a git-changes attestor", a)
				}
				att.targetRef = val
				return att, nil
			}),
		registry.BoolConfigOption(embedTreesOption,
			"Carry every head tree the proof walks, so the attestation verifies without the pushed pack or a repository. About 44 KB at the median; off by default.",
			false,
			func(a attestation.Attestor, val bool) (attestation.Attestor, error) {
				att, ok := a.(*ChangesAttestor)
				if !ok {
					return a, fmt.Errorf("unexpected attestor type: %T is not a git-changes attestor", a)
				}
				att.embedTrees = val
				return att, nil
			}),
	)
}

// ChangesAttestor is the git-changes/v0.1 predicate.
type ChangesAttestor struct {
	gitchanges.Attestation

	targetRef  string
	embedTrees bool
}

func NewChanges() *ChangesAttestor {
	return &ChangesAttestor{Attestation: gitchanges.Attestation{Changes: []gitchanges.WireChange{}, HeadTrees: []string{}}}
}

func (a *ChangesAttestor) Name() string                 { return ChangesName }
func (a *ChangesAttestor) Type() string                 { return ChangesType }
func (a *ChangesAttestor) RunType() attestation.RunType { return ChangesRunType }

func (a *ChangesAttestor) Schema() *jsonschema.Schema { return jsonschema.Reflect(&a.Attestation) }

// MarshalJSON writes the predicate without the unexported options.
func (a *ChangesAttestor) MarshalJSON() ([]byte, error) { return json.Marshal(&a.Attestation) }

// UnmarshalJSON reads a predicate back (a verifier decodes what was signed).
func (a *ChangesAttestor) UnmarshalJSON(b []byte) error { return json.Unmarshal(b, &a.Attestation) }

// Attest reads HEAD, the target branch the clone fetched and their merge-base,
// and signs the proof of the difference. Anything it cannot establish is a
// signed incomplete attestation with a reason, never an error that drops the
// attestation: a missing proof and an honest "could not" differ for the
// platform, which treats the second as a reason it can show.
func (a *ChangesAttestor) Attest(ctx *attestation.AttestationContext) error {
	repo, err := OpenRepository(ctx.WorkingDir())
	if err != nil {
		return err
	}
	head, headErr := repo.Head()
	if headErr != nil {
		// An unborn repository has nothing to change. Say so; the git attestor
		// is what refuses an unreadable HEAD.
		a.Attestation = gitchanges.Attestation{Version: 1, Hash: gitchanges.HashSHA1, Status: gitchanges.StatusIncomplete,
			Reason: incompleteUnbornRepo, Changes: []gitchanges.WireChange{}, HeadTrees: []string{}}
		return nil //nolint:nilerr // an unresolvable HEAD is the signed reason no_commit, by design
	}
	commit, verified, err := verifiedCommitObject(repo, head.Hash())
	if err != nil {
		return err
	}
	cOID, errC := gitchanges.ParseOID(verified)
	treeC, errT := gitchanges.ParseOID(commit.TreeHash.String())
	if errC != nil || errT != nil {
		return errors.New("the verified commit carries no sha1 id or tree")
	}
	facts, target, reason := a.baseFor(repo, commit, cOID, treeC)
	if reason != "" {
		a.Attestation = *gitchanges.NewIncomplete(cOID, treeC, reason)
		return nil
	}
	built, err := gitchanges.Encode(goGitTrees{repo}, facts.BaseTree, treeC)
	if err != nil {
		reason := incompleteTreeRead
		if isTooLarge(err) {
			reason = gitchanges.ReasonTooLarge
		}
		a.Attestation = *gitchanges.NewIncomplete(cOID, treeC, reason)
		return nil
	}
	carry, err := a.treesToCarry(ctx.WorkingDir(), repo, cOID, built)
	if err != nil {
		return err
	}
	a.Attestation = *gitchanges.Assemble(facts, target, built, carry)
	return nil
}

// baseFor establishes the facts the proof is about: the base X, the merge-base
// of the commit and the target tip the clone fetched, and its tree. A reason
// (and no facts) says why it could not.
func (a *ChangesAttestor) baseFor(repo *git.Repository, commit *object.Commit, cOID, treeC gitchanges.OID) (gitchanges.Facts, *gitchanges.Target, string) {
	none := gitchanges.Facts{}
	if shallow, ok := repo.Storer.(storer.ShallowStorer); ok {
		if s, err := shallow.Shallow(); err != nil || len(s) > 0 {
			return none, nil, incompleteShallow
		}
	}
	tip, targetRef, err := a.resolveTarget(repo)
	if err != nil {
		return none, nil, incompleteTarget
	}
	tipCommit, tipHash, err := verifiedCommitObject(repo, tip)
	if err != nil {
		return none, nil, incompleteTarget
	}
	bases, err := commit.MergeBase(tipCommit)
	if err != nil || len(bases) != 1 {
		return none, nil, incompleteBase
	}
	baseCommit, baseHash, err := verifiedCommitObject(repo, bases[0].Hash)
	if err != nil {
		return none, nil, incompleteBase
	}
	xOID, errX := gitchanges.ParseOID(baseHash)
	treeX, errT := gitchanges.ParseOID(baseCommit.TreeHash.String())
	if errX != nil || errT != nil {
		return none, nil, incompleteBase
	}
	return gitchanges.Facts{Commit: cOID, CommitTree: treeC, Base: xOID, BaseTree: treeX},
		&gitchanges.Target{Ref: targetRef, Tip: tipHash}, ""
}

func isTooLarge(err error) bool {
	r, _ := gitchanges.Reason(err)
	return r == gitchanges.ReasonTooLarge
}

// resolveTarget names the target branch's tip as the clone fetched it. The
// default is origin's default branch (refs/remotes/origin/HEAD); an explicit
// value is a short branch name, a remote-qualified one or a full ref. Tips come
// from what the clone fetched from the forge or Pushgate, never from the
// attestor asking anyone.
func (a *ChangesAttestor) resolveTarget(repo *git.Repository) (plumbing.Hash, string, error) {
	var candidates []plumbing.ReferenceName
	switch t := a.targetRef; {
	case t == "":
		// refs/remotes/origin/HEAD is written by git clone and absent from a
		// clone made some other way; main and master are then the guess. A
		// wrong guess costs a base_mismatch at the platform, never a wrong
		// answer.
		if ref, err := repo.Reference(plumbing.NewRemoteHEADReferenceName(changesDefaultRef), false); err == nil && ref.Type() == plumbing.SymbolicReference {
			candidates = append(candidates, ref.Target())
		} else {
			candidates = append(candidates, plumbing.NewRemoteReferenceName(changesDefaultRef, "main"), plumbing.NewRemoteReferenceName(changesDefaultRef, "master"))
		}
	case strings.HasPrefix(t, "refs/"):
		candidates = append(candidates, plumbing.ReferenceName(t))
	default:
		candidates = append(candidates, plumbing.NewRemoteReferenceName(changesDefaultRef, t), plumbing.NewBranchReferenceName(t),
			plumbing.ReferenceName("refs/remotes/"+t))
	}
	for _, name := range candidates {
		if ref, err := repo.Reference(name, true); err == nil && ref.Type() == plumbing.HashReference {
			return ref.Hash(), displayTarget(name), nil
		}
	}
	return plumbing.ZeroHash, "", errors.New("the target branch is not in this clone")
}

// displayTarget is the branch the forge calls the target: refs/heads/<name>.
func displayTarget(n plumbing.ReferenceName) string {
	if s := n.String(); strings.HasPrefix(s, "refs/remotes/") {
		if _, rest, ok := strings.Cut(strings.TrimPrefix(s, "refs/remotes/"), "/"); ok {
			return "refs/heads/" + rest
		}
	}
	return n.String()
}

// treesToCarry returns the raw head trees the pushed pack will not contain. A
// pack holds what the server lacks, so a head tree reachable from a ref the
// clone already knows the server has is left out. `git rev-list --objects-edge
// C --not --remotes` lists what a thin pack will hold (the edge commits' trees
// are left out, as pack-objects --thin leaves them); a head tree the walk
// reads that is not in that list is carried. A wrong prediction fails closed
// at verification (head_tree_missing), so it costs a re-mint, never a wrong
// answer. Without git on PATH, as root, or with --embed-head-trees, every head
// tree is carried.
func (a *ChangesAttestor) treesToCarry(dir string, repo *git.Repository, c gitchanges.OID, built *gitchanges.Built) ([][]byte, error) {
	var inPack map[string]bool
	if !a.embedTrees {
		inPack = packObjects(dir, c)
	}
	carry := make([][]byte, 0, len(built.HeadTrees))
	for _, id := range built.HeadTrees {
		if inPack[id.String()] {
			continue
		}
		raw, err := goGitTrees{repo}.Tree(id)
		if err != nil {
			return nil, err
		}
		carry = append(carry, raw)
	}
	return carry, nil
}

// packObjects is the set of object ids a thin push of c would send, or nil
// when git cannot say (which carries everything).
func packObjects(dir string, c gitchanges.OID) map[string]bool {
	if runningPrivileged() {
		return nil // root never execs git in the repository (runningPrivileged)
	}
	path, err := exec.LookPath("git")
	if err != nil {
		return nil
	}
	cmd := exec.Command(path, "-C", dir, "rev-list", "--objects-edge", c.String(), "--not", "--remotes") //nolint:gosec // dir is the attestation working directory; c is a verified object id
	var out bytes.Buffer
	cmd.Stdout = &out
	if cmd.Run() != nil {
		return nil
	}
	inPack := map[string]bool{}
	for _, line := range strings.Split(out.String(), "\n") {
		if f, _, _ := strings.Cut(line, " "); len(f) == 40 {
			inPack[f] = true
		}
	}
	return inPack
}

// goGitTrees reads raw tree objects from the repository.
type goGitTrees struct{ repo *git.Repository }

func (g goGitTrees) Tree(id gitchanges.OID) ([]byte, error) {
	obj, err := g.repo.Storer.EncodedObject(plumbing.TreeObject, plumbing.Hash(id))
	if err != nil {
		return nil, err
	}
	r, err := obj.Reader()
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return io.ReadAll(r)
}
