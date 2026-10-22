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

// B1 to B9 (alps2-linux-v5.md §3.2); every check runs, zero input fails.

var hex64re = regexp.MustCompile(`^[0-9a-f]{64}$`)

var unitRe = regexp.MustCompile(`^cilock-agent@[a-z_][a-z0-9_-]*\.service$`)

func isHex64(s string) bool { return hex64re.MatchString(s) }

// reasonB4mPending is the one refusal F1 gives a bind: the agent's mount table
// is not read back yet. B4m replaces it.
const reasonB4mPending = "the agent's mount table is not verified yet (B4m)"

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

// nodeKey (B2): the DER key hashes to spki_sha256 and node-key, and is P-256.
func nodeKey(f *failures, rg RegistrationFacts) (*ecdsa.PublicKey, string) {
	der, err := base64.StdEncoding.DecodeString(rg.Predicate.Key.SPKIDERB64)
	sum := sha256.Sum256(der)
	digest := hex.EncodeToString(sum[:])
	if err != nil || len(der) == 0 || digest != rg.Predicate.Key.SPKISHA256 || digest != rg.Subjects[SubjectNodeKey] {
		f.add(CheckRegistration, "the registration's node key DER does not hash to its spki_sha256 and node-key subject")
		return nil, ""
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if k, ok := pub.(*ecdsa.PublicKey); err == nil && ok && k.Curve == elliptic.P256() {
		return k, digest
	}
	f.add(CheckRegistration, "the registration's node key is not a P-256 public key")
	return nil, ""
}

// openReceipt (B1) verifies under the registered key, then reads the statement.
func openReceipt(f *failures, in Inputs, key *ecdsa.PublicKey) receipt {
	env := in.Receipt.Envelope
	if key == nil {
		f.add(CheckReceiptSignature, "the receipt cannot be verified: the registration names no usable node key")
		return receipt{}
	}
	v := cryptoutil.NewECDSAVerifier(key, crypto.SHA256)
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
	case err == nil:
		err = json.Unmarshal(st.Predicate, &lb)
	}
	for _, s := range st.Subject {
		if _, dup := subj[s.Name]; dup {
			err = fmt.Errorf("subject %q appears twice", s.Name)
		}
		subj[s.Name] = s.Digest["sha256"]
	}
	if err != nil || env.PayloadType != "application/vnd.in-toto+json" || (st.PredicateType != BoundaryPredicateType && st.PredicateType != BoundaryV5PredicateType) {
		f.add(CheckReceiptSignature, "the verified receipt is not a %s or %s statement (%s, %s, %v)", BoundaryPredicateType, BoundaryV5PredicateType, env.PayloadType, st.PredicateType, err)
		return receipt{}
	}
	return receipt{Predicate: lb, Subjects: subj, Type: st.PredicateType, Darwin: darwin}
}

func verify(in Inputs, p Policy) Result {
	var f failures
	rg := in.Registration
	key, nodeDigest := nodeKey(&f, rg)
	rc := openReceipt(&f, in, key)
	lb := rc.Predicate

	// B1: the verified receipt names the key that signed it.
	if rc.Subjects[SubjectNodeKey] != nodeDigest || !isHex64(nodeDigest) {
		f.add(CheckReceiptSignature, "the receipt's node-key subject is not the key that signed it")
	}

	checkRegistration(&f, in)
	checkTPM(&f, rg.Predicate, p)
	if rc.Darwin != nil {
		checkDarwin(&f, in, rc, key, p)
	} else {
		checkLinux(&f, lb, p)
	}
	checkAgent(&f, lb.Agent)
	checkBinding(&f, in, rc, p)
	checkReceiptTime(&f, in, rc)

	return Result{Credited: len(f) == 0, Failed: f, EKTrust: rg.Predicate.EK.Trust}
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

// B3: an ATTESTED TPM node, a fixed unrestricted signing key, a restricted AK.
func checkTPM(f *failures, reg NodeRegistration, p Policy) {
	if reg.AttestationFormat != "TPM" || reg.ProofKeyBinding != "ATTESTED" || reg.Custody != "tpm-fixed" {
		f.add(CheckTPMAttested, "the node is %s/%s/%s, want TPM/ATTESTED/tpm-fixed", reg.AttestationFormat, reg.ProofKeyBinding, reg.Custody)
	}
	k := reg.Key.Attributes
	if reg.Key.Algorithm != "ecdsa-p256" || !k.FixedTPM || !k.FixedParent || !k.SensitiveDataOrigin || !k.Sign || k.Restricted {
		f.add(CheckTPMAttested, "the node key is %s %+v, want ecdsa-p256 fixedTPM fixedParent sensitiveDataOrigin sign, not restricted", reg.Key.Algorithm, k)
	}
	if a := reg.AK.Attributes; !a.Restricted || !a.Sign || !a.FixedTPM || !a.FixedParent {
		f.add(CheckTPMAttested, "the AK is %+v, want restricted sign fixedTPM fixedParent", a)
	}
	checkEKTrust(f, reg, p)
}

// checkEKTrust (B3): an accepted EK trust; an allowlisted EK names its approver.
func checkEKTrust(f *failures, reg NodeRegistration, p Policy) {
	if !slices.Contains(p.AcceptedEKTrust, reg.EK.Trust) {
		f.add(CheckTPMAttested, "EK trust %q is not accepted by this verifier (accepted: %v)", reg.EK.Trust, p.AcceptedEKTrust)
	}
	if reg.EK.Trust == "tenant-ekpub-allowlist" && (reg.EK.ApprovedBy == nil || reg.EK.ApprovedBy.IdentityID == "" || reg.EK.ApprovedBy.ApprovedAt.IsZero()) {
		f.add(CheckTPMAttested, "the allowlisted EK names no approver")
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
	for _, d := range pr.Dropins {
		if !isHex64(d.SHA256) {
			f.add(CheckProfile, "drop-in %s has no digest", d.Path)
		}
		for _, x := range d.Directives {
			key := x.Section + "." + x.Key
			if !slices.Contains(p.AllowedDropinKeys, key) {
				f.add(CheckProfile, "drop-in %s sets %s=%s; a per-instance drop-in may set only %v", d.Path, key, x.Value, p.AllowedDropinKeys)
				continue
			}
			if key == "Service.BindPaths" {
				// systemd chases a bind source's symlinks, so a string check on it is
				// not a control: no bind is credited until B4m reads the mounts back.
				f.add(CheckMounts, "%s, so the bind in %s is not credited", reasonB4mPending, d.Path)
			}
		}
	}
}

func checkReadbackFacts(f *failures, lb LaunchBoundary) {
	required := []string{FactNoNewPrivs, FactCapBnd, FactCapEff, FactCapAmb, FactUID, FactNetnsDistinct}
	want := map[string]func(string) bool{
		FactNoNewPrivs:    func(v string) bool { return v == "1" },
		FactCapBnd:        isZeroCaps,
		FactCapEff:        isZeroCaps,
		FactCapAmb:        isZeroCaps,
		FactUID:           func(v string) bool { return lb.Agent.UID > 0 && v == strconv.Itoa(lb.Agent.UID) },
		FactNetnsDistinct: func(v string) bool { return v == "true" },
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
// work not built yet (B4m, F1d), with the failures each must show.
func Pending() map[string][]Failure {
	both := []Failure{{CheckMounts, reasonB4mPending}, {CheckReadback, reasonFreshUnproven}}
	return map[string][]Failure{"valid": both, "b4m-mounts-ancestor-bind-masked": both, "b4m-mounts-nsfs-root": both}
}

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
// ID the verifier recomputes from what the same statement already carries,
// the tenant and the EK digest. The trust domain is the one segment the
// registration cannot pin; B1c compares it to the collection leaf's.
func checkNodeSPIFFEID(f *failures, reg NodeRegistration) {
	td, _, _, ok := ParseNodeSPIFFEID(reg.Node.SPIFFEID)
	want := ""
	if node, err := NodeUUID(reg.Node.TenantID, reg.EK.SPKISHA256); ok && err == nil {
		want, _ = NodeSPIFFEID(td, reg.Node.TenantID, node)
	}
	if want == "" || reg.Node.SPIFFEID != want {
		f.add(CheckRegistration, "the registration's node.spiffe_id %q is not the node ID of tenant %q and EK %q", reg.Node.SPIFFEID, reg.Node.TenantID, reg.EK.SPKISHA256)
	}
}
