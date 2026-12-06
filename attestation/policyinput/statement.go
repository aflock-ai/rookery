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

package policyinput

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

const statementTypeV1 = "https://in-toto.io/Statement/v1"

var (
	uuidV5Pattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

// Subject name prefixes (spec/shapes README, "Subjects").
const (
	SubjectCommit  = "commit:"
	SubjectChange  = "change:"
	SubjectRequest = "request:"
)

// Statement is an in-toto Statement v1 carrying one of this package's
// predicates, its subjects checked. Exactly one predicate pointer is set.
type Statement struct {
	PredicateType string
	// Commit and CommitDigest: the commit:<sha> subject of a declared-work or
	// policy-addition statement (the digest is the commit object's gitoid).
	Commit       string
	CommitDigest string
	// ChangeID, ChangeDigest, RequestID, RequestDigest: the change:<id> and
	// request:<uuidv5> subjects of a policy-exception statement. ChangeDigest
	// equals ChangeDigest(repo, head, tree, base) of the predicate.
	ChangeID        string
	ChangeDigestHex string
	RequestID       string
	RequestDigest   string

	DeclaredWork    *DeclaredWork
	PolicyAddition  *PolicyAddition
	PolicyException *PolicyException
}

type rawSubject struct {
	Name   string `json:"name"`
	Digest Digest `json:"digest"`
}

type rawStatement struct {
	Type          string          `json:"_type"`
	Subject       []rawSubject    `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

// IsPolicyInputStatement reports whether raw is a JSON object whose
// predicateType is in this package's namespace (declared-work,
// policy-addition or policy-exception, any version). A signer refuses such a
// statement unless ParseStatement accepts it, so a later version it does not
// know is refused rather than signed unchecked.
func IsPolicyInputStatement(raw []byte) bool {
	var head struct {
		PredicateType string `json:"predicateType"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return false
	}
	for _, t := range Types() {
		// Every version of the type: its URI without the trailing version.
		if strings.HasPrefix(head.PredicateType, t[:strings.LastIndex(t, "/")+1]) {
			return true
		}
	}
	return false
}

// ParseStatement decodes an in-toto Statement v1 strictly, parses its
// predicate under its predicateType, and checks its subjects: one
// commit:<sha> for declared-work and policy-addition; one change:<id> bound to
// the predicate's repo, head, tree and base, and one request:<uuidv5>, for
// policy-exception. It does not check a signature.
func ParseStatement(raw []byte) (Statement, error) {
	var st rawStatement
	if err := decodeStrict(raw, &st); err != nil {
		return Statement{}, fmt.Errorf("statement: %w", err)
	}
	if st.Type != statementTypeV1 {
		return Statement{}, fmt.Errorf("statement _type %q is not %s", st.Type, statementTypeV1)
	}
	out := Statement{PredicateType: st.PredicateType}
	var err error
	switch st.PredicateType {
	case DeclaredWorkType:
		var p DeclaredWork
		if p, err = ParseDeclaredWork(st.Predicate); err == nil {
			out.DeclaredWork = &p
			out.Commit, out.CommitDigest, err = commitSubject(st.Subject)
		}
	case PolicyAdditionType:
		var p PolicyAddition
		if p, err = ParsePolicyAddition(st.Predicate); err == nil {
			out.PolicyAddition = &p
			out.Commit, out.CommitDigest, err = commitSubject(st.Subject)
		}
	case PolicyExceptionType:
		var p PolicyException
		if p, err = ParsePolicyException(st.Predicate); err == nil {
			out.PolicyException = &p
			err = exceptionSubjects(st.Subject, p, &out)
		}
	default:
		return Statement{}, fmt.Errorf("predicate type %q is not one this verifier knows", st.PredicateType)
	}
	if err != nil {
		return Statement{}, err
	}
	return out, nil
}

func subjectDigest(s rawSubject) (string, error) {
	if err := s.Digest.validate(); err != nil {
		return "", fmt.Errorf("subject %s: %w", s.Name, err)
	}
	return s.Digest["sha256"], nil
}

func commitSubject(subjects []rawSubject) (string, string, error) {
	if len(subjects) != 1 {
		return "", "", fmt.Errorf("statement names %d subjects; want one %s<sha>", len(subjects), SubjectCommit)
	}
	id, ok := strings.CutPrefix(subjects[0].Name, SubjectCommit)
	if !ok || !commitPattern.MatchString(id) {
		return "", "", fmt.Errorf("subject %q is not %s<full lowercase sha1>", subjects[0].Name, SubjectCommit)
	}
	d, err := subjectDigest(subjects[0])
	return id, d, err
}

func exceptionSubjects(subjects []rawSubject, p PolicyException, out *Statement) error {
	if len(subjects) != 2 {
		return fmt.Errorf("statement names %d subjects; want one %s<id> and one %s<uuidv5>", len(subjects), SubjectChange, SubjectRequest)
	}
	for _, s := range subjects {
		if err := exceptionSubject(s, out); err != nil {
			return err
		}
	}
	want, err := ChangeDigest(p.Repo, p.Head, p.Tree, p.Base)
	if err != nil {
		return err
	}
	if out.ChangeDigestHex != want {
		return fmt.Errorf("change subject digest %s does not bind this repo, head, tree and base (want %s)", out.ChangeDigestHex, want)
	}
	return nil
}

// exceptionSubject records one change:<id> or request:<uuidv5> subject; a
// second of either, or any other name, is refused.
func exceptionSubject(s rawSubject, out *Statement) error {
	d, err := subjectDigest(s)
	if err != nil {
		return err
	}
	if id, ok := strings.CutPrefix(s.Name, SubjectChange); ok && out.ChangeID == "" {
		if !printablePattern.MatchString(id) {
			return fmt.Errorf("change id %q is empty or not printable ASCII", id)
		}
		out.ChangeID, out.ChangeDigestHex = id, d
		return nil
	}
	if id, ok := strings.CutPrefix(s.Name, SubjectRequest); ok && out.RequestID == "" {
		if !uuidV5Pattern.MatchString(id) {
			return fmt.Errorf("request id %q is not a lowercase UUIDv5", id)
		}
		out.RequestID, out.RequestDigest = id, d
		return nil
	}
	return fmt.Errorf("subject %q is not the one %s or the one %s subject", s.Name, SubjectChange, SubjectRequest)
}

// ChangeDigest is the change subject's digest: lowercase hex sha256 of the
// canonical JSON (RFC 8785) of {repo, head, tree, base}. Repo is refused
// unless it is printable ASCII without '"' or '\', so the canonical form is
// the plain concatenation below and needs no escaping rules.
func ChangeDigest(repo, head, tree, base string) (string, error) {
	if !printablePattern.MatchString(repo) {
		return "", fmt.Errorf("repo %q is empty or not printable ASCII", repo)
	}
	for _, c := range []string{head, tree, base} {
		if !commitPattern.MatchString(c) {
			return "", fmt.Errorf("%q is not a full lowercase sha1 object id", c)
		}
	}
	canonical := `{"base":"` + base + `","head":"` + head + `","repo":"` + repo + `","tree":"` + tree + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:]), nil
}
