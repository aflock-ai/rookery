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

package nodeevidence

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
)

// B1 to B9 (alps2-linux-v5.md §3.2); every check runs, zero input fails,
// except that a registration known not to verify (Unverified) is refused by
// B2 with its reasons and one B1 row, since B3-B9 would read nothing.

var hex64re = regexp.MustCompile(`^[0-9a-f]{64}$`)

var unitRe = regexp.MustCompile(`^cilock-agent@[a-z_][a-z0-9_-]*\.service$`)

func isHex64(s string) bool { return hex64re.MatchString(s) }

type failures []Failure

func (f *failures) add(c Check, format string, args ...any) {
	*f = append(*f, Failure{Check: c, Reason: fmt.Sprintf(format, args...)})
}

// receipt is the statement of a payload verified under the registered node key.
// Type is the verified predicate type; for v5, Darwin is the whole predicate
// and Predicate holds only the members v5 shares with v4.
type receipt struct {
	Predicate LaunchBoundary
	Subjects  map[string]string
	Type      string
	Darwin    *LaunchBoundaryV5
}

// nodeKeyCurve is the curve a node key of alg is on, or false for any other alg.
func nodeKeyCurve(alg string) (elliptic.Curve, bool) {
	switch alg {
	case NodeKeyECDSAP256:
		return elliptic.P256(), true
	case NodeKeyECDSAP384:
		return elliptic.P384(), true
	}
	return nil, false
}

// NodeKeyHash is the hash a node key signs with: SHA-384 for P-384, SHA-256
// for P-256, and 0 for any other key. The key decides, never a field: DSSE
// carries no authenticated hash name.
func NodeKeyHash(k *ecdsa.PublicKey) crypto.Hash {
	switch k.Curve {
	case elliptic.P256():
		return crypto.SHA256
	case elliptic.P384():
		return crypto.SHA384
	}
	return 0
}

// nodeKey (B2): the DER key hashes to spki_sha256 and node-key, and is on the
// curve key.algorithm names (P-256 or P-384).
func nodeKey(f *failures, rg RegistrationFacts) (*ecdsa.PublicKey, string) {
	der, err := base64.StdEncoding.DecodeString(rg.Predicate.Key.SPKIDERB64)
	sum := sha256.Sum256(der)
	digest := hex.EncodeToString(sum[:])
	if err != nil || len(der) == 0 || digest != rg.Predicate.Key.SPKISHA256 || digest != rg.Subjects[SubjectNodeKey] {
		f.add(CheckRegistration, "the registration's node key DER does not hash to its spki_sha256 and node-key subject")
		return nil, ""
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	curve, known := nodeKeyCurve(rg.Predicate.Key.Algorithm)
	if k, ok := pub.(*ecdsa.PublicKey); err == nil && ok && known && k.Curve == curve {
		return k, digest
	}
	f.add(CheckRegistration, "the registration's node key is not a public key on the curve its algorithm %q names (want ecdsa-p256 or ecdsa-p384)", rg.Predicate.Key.Algorithm)
	return nil, ""
}

// boundaryTypes are the receipt types openReceipt reads: v4 and v6 (Linux),
// v5 (darwin).
var boundaryTypes = []string{BoundaryPredicateType, BoundaryV5PredicateType, BoundaryV6PredicateType}

// openReceipt (B1) verifies under the registered key, then reads the statement.
func openReceipt(f *failures, in Inputs, key *ecdsa.PublicKey) receipt {
	env := in.Receipt.Envelope
	if key == nil {
		f.add(CheckReceiptSignature, "the receipt cannot be verified: the registration names no usable node key")
		return receipt{}
	}
	v := cryptoutil.NewECDSAVerifier(key, NodeKeyHash(key))
	if _, err := env.Verify(dsse.VerifyWithVerifiers(v)); err != nil {
		f.add(CheckReceiptSignature, "the receipt does not verify under the registered node key: %v", err)
		// The keyid is unsigned, so it only names the failure, never passes one.
		if kid, _ := v.KeyID(); !slices.ContainsFunc(env.Signatures, func(s dsse.Signature) bool { return s.KeyID == kid }) {
			f.add(CheckRegistration, "the receipt is signed by a key no node registration names")
		}
		return receipt{}
	}
	var st intoto.Statement
	var lb LaunchBoundary
	var darwin *LaunchBoundaryV5
	subj := map[string]string{}
	err := json.Unmarshal(env.Payload, &st)
	switch {
	case err == nil && st.PredicateType == BoundaryV5PredicateType:
		if darwin, err = openDarwin(env.Payload, st.Predicate); err == nil {
			lb = darwin.shared()
		}
	case err == nil && st.PredicateType == BoundaryV6PredicateType:
		lb, err = openV6(env.Payload, st.Predicate)
	case err == nil:
		err = json.Unmarshal(st.Predicate, &lb)
	}
	for _, s := range st.Subject {
		if _, dup := subj[s.Name]; dup {
			err = fmt.Errorf("subject %q appears twice", s.Name)
		}
		subj[s.Name] = s.Digest["sha256"]
	}
	if err != nil || env.PayloadType != "application/vnd.in-toto+json" || !slices.Contains(boundaryTypes, st.PredicateType) {
		f.add(CheckReceiptSignature, "the verified receipt is not a %v statement (%s, %s, %v)", boundaryTypes, env.PayloadType, st.PredicateType, err)
		return receipt{}
	}
	return receipt{Predicate: lb, Subjects: subj, Type: st.PredicateType, Darwin: darwin}
}

func verify(in Inputs, p Policy) Result {
	var f failures
	rg := in.Registration
	if !rg.SignerChainsToAnchor && len(rg.Unverified) > 0 {
		return unverifiedRegistration(rg)
	}
	key, nodeDigest := nodeKey(&f, rg)
	rc := openReceipt(&f, in, key)
	lb := rc.Predicate

	// B1: the verified receipt names the key that signed it.
	if rc.Subjects[SubjectNodeKey] != nodeDigest || !isHex64(nodeDigest) {
		f.add(CheckReceiptSignature, "the receipt's node-key subject is not the key that signed it")
	}

	checkRegistration(&f, in)
	checkCustody(&f, rg.Predicate, p)
	if rc.Darwin != nil {
		checkDarwin(&f, in, rc, key, p)
	} else {
		checkLinux(&f, lb, p)
	}
	checkAgent(&f, lb.Agent)
	checkBinding(&f, in, rc, p)
	checkReceiptTime(&f, in, rc)

	return Result{Credited: len(f) == 0, Failed: f, EKTrust: rg.Predicate.EKTrust()}
}

// unverifiedRegistration refuses a registration that did not verify under
// the anchor and says why, input by input (judge#15295). Its predicate is not
// evidence, so no node key opens the receipt, and every B3-B9 row would only
// restate that; B1 says the receipt was not checked instead. Refused: B2
// always fails here.
func unverifiedRegistration(rg RegistrationFacts) Result {
	var f failures
	for _, why := range rg.Unverified {
		f.add(CheckRegistration, "%s", why)
	}
	f.add(CheckReceiptSignature, "the receipt is not checked: the node registration did not verify, so it names no node key to check it under")
	return Result{Credited: false, Failed: f, EKTrust: rg.Predicate.EKTrust()}
}

// checkLinux is B4, B4m, B5 and B9 for a v4 receipt (a systemd unit).
func checkLinux(f *failures, lb LaunchBoundary, p Policy) {
	checkProfile(f, lb.Profile, p)
	checkReadback(f, lb)

	// B9: dedicated uid (D4) and an honest coverage statement.
	if !lb.Launch.UIDExclusive {
		f.add(CheckCoverage, "the agent uid was not exclusive to the unit at launch (shared-uid launches are capped at ALPS 1)")
	}
	if c := lb.Coverage; c.LaterImages != "not-covered" || c.SameUIDOutsideUnit != "none-at-launch" || c.Descendants != "cgroup" {
		f.add(CheckCoverage, "the coverage statement is %+v, want later_images=not-covered, same_uid_outside_unit=none-at-launch, descendants=cgroup", c)
	}
}

// B2: anchored, timestamped, valid, active, same tenant (key: see nodeKey).
func checkRegistration(f *failures, in Inputs) {
	rg, reg := in.Registration, in.Registration.Predicate
	if !rg.SignerChainsToAnchor {
		f.add(CheckRegistration, "the node registration is not signed by the pinned platform anchor")
	}
	if rg.TimestampedAt.IsZero() {
		f.add(CheckRegistration, "the node registration carries no verified timestamp")
	}
	if v, t := reg.Valid, in.Receipt.TimestampedAt; t.IsZero() || v.NotBefore.IsZero() || t.Before(v.NotBefore) || t.After(v.NotAfter) {
		f.add(CheckRegistration, "the registration's validity [%s, %s] does not contain the receipt's time %s", fmtT(v.NotBefore), fmtT(v.NotAfter), fmtT(t))
	}
	if rg.Revocation != RevocationActive {
		f.add(CheckRegistration, "the node registration is not known to be unrevoked (%q)", rg.Revocation)
	}
	checkNodeSPIFFEID(f, reg)
	if in.Collection.TenantID == "" || reg.Node.TenantID != in.Collection.TenantID {
		f.add(CheckRegistration, "the node is registered to tenant %q, the collection belongs to %q", reg.Node.TenantID, in.Collection.TenantID)
	}
}

// B4: a published template, a recomputing digest, drop-ins naming user/workspace.
func checkProfile(f *failures, pr Profile, p Policy) {
	if pr.Kind != "systemd-unit" || !unitRe.MatchString(pr.Unit) {
		f.add(CheckProfile, "profile %s %q is not a cilock-agent@ systemd unit", pr.Kind, pr.Unit)
	}
	if !isHex64(pr.TemplateSHA256) || !slices.Contains(p.PublishedTemplates, pr.TemplateSHA256) {
		f.add(CheckProfile, "boundary profile not published: template %s is not in the published set", pr.TemplateSHA256)
	}
	if d, err := BoundaryDigest(pr); err != nil || d != pr.BoundarySHA256 {
		f.add(CheckProfile, "boundary_sha256 %s does not recompute from the profile's template and drop-ins", pr.BoundarySHA256)
	}
	checkDropin(f, pr, p)
}

// ProfileFailures is B4 alone: a producer (nodeunit) tests the profile it
// builds from a rendered drop-in against the verifier, not its own idea of it.
func ProfileFailures(pr Profile, p Policy) []Failure {
	var f failures
	checkProfile(&f, pr, p)
	return f
}

const (
	keyUser    = "Service.User"
	keyWorkDir = "Service.WorkingDirectory"
	keyRWPaths = "Service.ReadWritePaths"
)

// dropinRules is the value rule of every key a per-instance drop-in may set.
// Policy.AllowedDropinKeys can narrow this set and never widen it.
var dropinRules = map[string]func(pr Profile, v string) error{
	keyUser: func(pr Profile, v string) error {
		if inst := strings.TrimSuffix(strings.TrimPrefix(pr.Unit, "cilock-agent@"), ".service"); v != inst {
			return fmt.Errorf("user %q is not the unit's instance %q", v, inst)
		}
		return nil
	},
	keyWorkDir: func(_ Profile, v string) error { return ValidWorkspace(v) },
	keyRWPaths: func(_ Profile, v string) error { return ValidWorkspace(v) },
}

// checkDropin (B4) admits exactly the drop-in `cilock node enable-agent`
// writes: one file at AgentDropinPath, User= the unit's own instance once,
// and the workspace as WorkingDirectory= and ReadWritePaths=, each at most
// once, both or neither, equal. A second file, a second User= or a second
// ReadWritePaths= would each widen what systemd applies past what one
// directive's value says.
func checkDropin(f *failures, pr Profile, p Policy) {
	if want := AgentDropinPath(pr.Unit); len(pr.Dropins) != 1 || pr.Dropins[0].Path != want {
		paths := make([]string, 0, len(pr.Dropins))
		for _, d := range pr.Dropins {
			paths = append(paths, d.Path)
		}
		f.add(CheckProfile, "the unit loads drop-ins %q, want exactly %s", paths, want)
	}
	seen := dropinValues(f, pr, p)
	if n := len(seen[keyUser]); n != 1 {
		f.add(CheckProfile, "the drop-ins set User= %d times, want exactly once", n)
	}
	wd, rw := seen[keyWorkDir], seen[keyRWPaths]
	if len(wd) > 1 || len(rw) > 1 || len(wd) != len(rw) || (len(wd) == 1 && wd[0] != rw[0]) {
		f.add(CheckProfile, "the workspace is WorkingDirectory=%q and ReadWritePaths=%q, want one path, both or neither", wd, rw)
	}
	// systemd chases a ReadWritePaths path's symlinks and binds what it finds,
	// so this string is not the control: B4m (checkMounts) credits the bind
	// from the mount table alone.
}

// dropinValues refuses every directive with no value rule, or one the
// policy does not admit, or whose value its rule refuses, and returns the
// admitted values by key, in file order.
func dropinValues(f *failures, pr Profile, p Policy) map[string][]string {
	seen := map[string][]string{}
	for _, d := range pr.Dropins {
		if !isHex64(d.SHA256) {
			f.add(CheckProfile, "drop-in %s has no digest", d.Path)
		}
		for _, x := range d.Directives {
			key := x.Section + "." + x.Key
			rule, ok := dropinRules[key]
			if !ok || !slices.Contains(p.AllowedDropinKeys, key) {
				f.add(CheckProfile, "drop-in %s sets %s=%s; a per-instance drop-in may set only %v, each with its value rule", d.Path, key, x.Value, p.AllowedDropinKeys)
				continue
			}
			if err := rule(pr, x.Value); err != nil {
				f.add(CheckProfile, "drop-in %s sets %s=%s: %v", d.Path, key, x.Value, err)
			}
			seen[key] = append(seen[key], x.Value)
		}
	}
	return seen
}

// AgentDropinPath is the one drop-in path the node accepts for unit (the
// node's gate, nodeunit.DropInPath, is built on it).
func AgentDropinPath(unit string) string {
	return "/etc/systemd/system/" + unit + ".d/10-agent.conf"
}

// workspaceRoots are where a workspace may sit; the charset excludes
// everything a unit file interprets (whitespace, quotes, \, %, ;, and the -,
// + and ~ path prefixes).
var (
	workspaceRoots   = []string{"/srv/", "/var/lib/cilock-agent/"}
	workspacePattern = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
)

// ValidWorkspace is the one rule for an agent workspace, shared by the node
// (enable-agent and its gate) and the verifier (B4): a clean absolute path of
// [A-Za-z0-9._/-], at most 200 bytes, strictly below one of workspaceRoots,
// with no element starting with a dash or a dot.
func ValidWorkspace(ws string) error {
	if len(ws) > 200 || !workspacePattern.MatchString(ws) || path.Clean(ws) != ws {
		return fmt.Errorf("workspace %q: want a clean absolute path of [A-Za-z0-9._/-]", ws)
	}
	for _, elem := range strings.Split(ws[1:], "/") {
		if strings.HasPrefix(elem, "-") || strings.HasPrefix(elem, ".") {
			return fmt.Errorf("workspace %q: no element may start with a dash or a dot", ws)
		}
	}
	for _, root := range workspaceRoots {
		if strings.HasPrefix(ws, root) && len(ws) > len(root) {
			return nil
		}
	}
	return fmt.Errorf("workspace %q: must sit below one of %v", ws, workspaceRoots)
}

func checkReadbackFacts(f *failures, lb LaunchBoundary) {
	required := []string{FactNoNewPrivs, FactCapBnd, FactCapEff, FactCapAmb, FactUID, FactNetnsDistinct}
	want := map[string]func(string) bool{
		FactNoNewPrivs:    func(v string) bool { return v == "1" },
		FactCapBnd:        isZeroCaps,
		FactCapEff:        isZeroCaps,
		FactCapAmb:        isZeroCaps,
		FactUID:           func(v string) bool { return lb.Agent.UID > 0 && v == strconv.Itoa(lb.Agent.UID) },
		FactNetnsDistinct: func(v string) bool { return v == factTrue },
	}
	seen := map[string]int{}
	for _, x := range lb.Readback {
		if x.Status == StatusFailed {
			f.add(CheckReadback, "read-back %s failed", x.Fact)
		}
		ok, required := want[x.Fact]
		if !required {
			continue
		}
		seen[x.Fact]++
		if x.Status != StatusObserved || !ok(x.Value) {
			f.add(CheckReadback, "read-back %s = %q (%s), want an observed allowed value", x.Fact, x.Value, x.Status)
		}
	}
	for _, name := range required {
		if seen[name] != 1 {
			f.add(CheckReadback, "read-back %s appears %d times, want exactly once", name, seen[name])
		}
	}
}

// ReadbackFactFailures is B5's read-back half, without the masked-path half
// (M7, which needs a host resolution): a receipt producer tests its
// read-back against the verifier, not against its own idea of it.
func ReadbackFactFailures(lb LaunchBoundary) []Failure {
	var f failures
	checkReadbackFacts(&f, lb)
	return f
}

// B5: each required fact observed exactly once with its value, none failed,
// then every required denied path masked. A v5 (darwin) receipt is read by
// checkDarwin instead.
func checkReadback(f *failures, lb LaunchBoundary) {
	checkReadbackFacts(f, lb)
	checkMounts(f, lb) // B4m: the same rows, read for other paths to the same objects
	checkMasked(f, lb)
	if lb.Egress.Mode != "none" {
		f.add(CheckReadback, "egress mode %q, want none (profile v1)", lb.Egress.Mode)
	}
}

// isZeroCaps reads a /proc/<pid>/status capability mask (hex) and requires 0.
func isZeroCaps(v string) bool {
	n, err := strconv.ParseUint(v, 16, 64)
	return err == nil && n == 0
}

// B6: agent, cilock, its #! interpreters, argv and env names are measured.
func checkAgent(f *failures, a Agent) {
	if a.UID <= 0 {
		f.add(CheckAgentMeasured, "agent uid %d: the agent must run as an unprivileged uid", a.UID)
	}
	for name, d := range map[string]string{"argv": a.ArgvSHA256, "environment names": a.EnvNamesSHA256} {
		if !isHex64(d) {
			f.add(CheckAgentMeasured, "%s digest missing", name)
		}
	}
	if a.Interpreters == nil { // v2 states [] for a native binary
		f.add(CheckAgentMeasured, "the interpreter chain is not stated")
	}
	ms := map[string]Measured{"agent executable": a.Exe, "cilock executable": a.CilockExe}
	for i, in := range a.Interpreters {
		if !path.IsAbs(in.Path) || path.Clean(in.Path) != in.Path {
			in.SHA256 = "" // an unreadable path is not a measurement
		}
		ms[fmt.Sprintf("interpreter %d %q", i, in.Path)] = Measured{SHA256: in.SHA256, Source: in.Source}
	}
	for name, m := range ms {
		if !isHex64(m.SHA256) || m.Source != SourceShimMeasured {
			f.add(CheckAgentMeasured, "%s not measured (sha256 %q, source %q)", name, m.SHA256, m.Source)
		}
	}
}

// B7: the collection's leaf is the receipt's session key, stamped in the launch.
func checkBinding(f *failures, in Inputs, rc receipt, p Policy) {
	lb := rc.Predicate
	leaf := in.Collection.LeafSPKISHA256
	if !isHex64(leaf) || leaf != rc.Subjects[SubjectSessionKey] || leaf != lb.Session.KeySHA256 {
		f.add(CheckSessionBinding, "the collection is not signed by the receipt's session key")
	}
	end := p.Now
	if lb.Launch.EndedAt != nil {
		end = *lb.Launch.EndedAt
	}
	t := in.Collection.TimestampedAt
	if t.IsZero() || lb.Launch.StartedAt.IsZero() || end.IsZero() || t.Before(lb.Launch.StartedAt) || t.After(end) {
		f.add(CheckSessionBinding, "the collection's timestamp %s is not inside the launch [%s, %s]", fmtT(t), fmtT(lb.Launch.StartedAt), fmtT(end))
	}
	if c := in.Collection; t.IsZero() || c.LeafNotBefore.IsZero() || c.LeafNotAfter.IsZero() || t.Before(c.LeafNotBefore) || t.After(c.LeafNotAfter) {
		f.add(CheckSessionBinding, "the collection's timestamp %s is outside its leaf's validity [%s, %s]", fmtT(t), fmtT(c.LeafNotBefore), fmtT(c.LeafNotAfter))
	}
	checkNodeSigned(f, in, lb)
}

// checkNodeSigned is B7's node-signer parts (alps2-node-signer.md section
// 5.3): the session key lived in the node's memory (B7c), the collection's
// leaf names the principal the receipt names (B7d), and the collection names
// exactly this receipt, by the gitoid of its stored bytes (B7e).
func checkNodeSigned(f *failures, in Inputs, lb LaunchBoundary) {
	if lb.Session.KeyCustody != KeyCustodyNodeMemory {
		f.add(CheckSessionBinding, "B7c: the receipt's session key custody %q is not %q", lb.Session.KeyCustody, KeyCustodyNodeMemory)
	}
	if p := lb.Session.Principal; p == "" || in.Collection.LeafSPIFFEID != p {
		f.add(CheckSessionBinding, "B7d: the collection's leaf names %q, not the receipt's principal %q", in.Collection.LeafSPIFFEID, p)
	}
	if s := in.Collection.LaunchReceiptSubjects; len(s) != 1 || !isHex64(s[0]) || s[0] != in.Receipt.Gitoid {
		f.add(CheckSessionBinding, "B7e: the collection names launch receipts %q, not exactly this receipt %q", s, in.Receipt.Gitoid)
	}
}

// B8: the receipt's TSA time is in the registration's window and after launch.
func checkReceiptTime(f *failures, in Inputs, rc receipt) {
	t, v := in.Receipt.TimestampedAt, in.Registration.Predicate.Valid
	if t.IsZero() {
		f.add(CheckReceiptTime, "the receipt carries no verified timestamp")
		return
	}
	if v.NotBefore.IsZero() || v.NotAfter.IsZero() || t.Before(v.NotBefore) || t.After(v.NotAfter) {
		f.add(CheckReceiptTime, "the receipt's timestamp %s is outside the registration's validity [%s, %s]", fmtT(t), fmtT(v.NotBefore), fmtT(v.NotAfter))
	}
	if r := in.Registration.TimestampedAt; r.IsZero() || t.Before(r) {
		f.add(CheckReceiptTime, "the receipt's timestamp %s precedes the registration's %s", fmtT(t), fmtT(r))
	}
	if s := rc.Predicate.Launch.StartedAt; s.IsZero() || t.Before(s) {
		f.add(CheckReceiptTime, "the receipt's timestamp %s precedes the launch it describes (%s)", fmtT(t), fmtT(s))
	}
}

// checkMasked (B5, M7): each required denied path is masked in the raw rows
// (mountmask.go); Real may only be the path itself, or /run/X for /var/run/X.
func checkMasked(f *failures, lb LaunchBoundary) {
	v, why := newMaskView(lb.Mounts, lb.Session.MainPID)
	count, real := map[string]int{}, map[string]string{}
	for _, d := range lb.Mounts.DeniedReal {
		count[d.Path]++
		real[d.Path] = d.Real
	}
	for _, p := range RequiredDeniedPaths {
		r := real[p]
		switch {
		case count[p] != 1:
			f.add(CheckReadback, "denied path %s is resolved %d times in denied_real, want exactly once", p, count[p])
		case r != p && (!strings.HasPrefix(p, "/var/run/") || r != "/run/"+strings.TrimPrefix(p, "/var/run/")):
			f.add(CheckReadback, "denied path %s resolves to %q, which is neither itself nor its /run alias", p, r)
		case v == nil:
			f.add(CheckReadback, "denied path %s is unknown: %s", p, why)
		default:
			if ok, why := v.masked(r); !ok {
				f.add(CheckReadback, "denied path %s (%s) is not shown inaccessible by the mount rows: %s", p, r, why)
			}
		}
	}
}

func fmtT(t time.Time) string {
	if t.IsZero() {
		return "none"
	}
	return t.UTC().Format(time.RFC3339)
}

// Pending is internal to the tests: credited vectors Verify refuses only for
// work not built yet, with the failures each must show. B4m and F1d landed,
// so none is; the next unbuilt check adds its vectors here.
func Pending() map[string][]Failure { return map[string][]Failure{} }

// PendingRefusal: refused for exactly its pending reasons, each one present.
func PendingRefusal(name string, r Result) error {
	want, seen := Pending()[name], map[int]bool{}
	for _, f := range r.Failed {
		i := slices.IndexFunc(want, func(w Failure) bool { return f.Check == w.Check && strings.Contains(f.Reason, w.Reason) })
		if i < 0 {
			return fmt.Errorf("%s fails %s for a reason that is not pending: %s", name, f.Check, f.Reason)
		}
		seen[i] = true
	}
	if r.Credited || len(seen) != len(want) {
		return fmt.Errorf("%s: credited %v, %d of %d pending reasons seen: delete what landed from Pending", name, r.Credited, len(seen), len(want))
	}
	return nil
}

// checkNodeSPIFFEID (B2): the registration's node.spiffe_id is exactly the
// ID the verifier recomputes from what the same statement already carries:
// the tenant and the EK digest. A registration that names no EK names no
// node ID. The trust domain is the one segment the registration cannot pin;
// B1c compares it to the collection leaf's.
func checkNodeSPIFFEID(f *failures, reg NodeRegistration) {
	td, _, _, ok := ParseNodeSPIFFEID(reg.Node.SPIFFEID)
	// The signed format picks the name space: an App-Attested Secure Enclave
	// node is named by its own key (node-se:), every other node by its EK
	// (node-ek:). An Apple row carrying a node-ek: ID, or the reverse, fails.
	name, what, derive := "", "EK", NodeUUID
	if reg.EK != nil {
		name = reg.EK.SPKISHA256
	}
	if reg.AttestationFormat == FormatAppleAppAttest {
		name, what, derive = reg.Key.SPKISHA256, "Secure Enclave key", NodeSEUUID
	}
	want := ""
	if node, err := derive(reg.Node.TenantID, name); ok && err == nil {
		want, _ = NodeSPIFFEID(td, reg.Node.TenantID, node)
	}
	if want == "" || reg.Node.SPIFFEID != want {
		f.add(CheckRegistration, "the registration's node.spiffe_id %q is not the node ID of tenant %q and %s %q", reg.Node.SPIFFEID, reg.Node.TenantID, what, name)
	}
}
