// Copyright 2025 The Aflock Authors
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

package cli

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/workflow"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/keyguard"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/cilock/internal/workspaceremote"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/aflock-ai/rookery/plugins/attestors/material"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/aflock-ai/rookery/plugins/attestors/secretscan"
	gogit "github.com/go-git/go-git/v5"
	"github.com/gobwas/glob"
	"github.com/spf13/cobra"
)

var alwaysRunAttestors = []attestation.Attestor{product.New(), material.New()}

// defaultAttestorNames lists the always-on attestor names that
// --no-default-attestor can disable. Kept in sync with
// alwaysRunAttestors; if a name appears here it MUST be present in
// the slice above and vice versa.
var defaultAttestorNames = []string{product.Name, material.Name}

// applyNoDefaultAttestors filters out always-on attestors named in
// the operator's --no-default-attestor flags. Hard-fails when the
// shouldAutoDetect decides whether workload auto-detection runs for a run.
//
// Default behavior: auto-detect ONLY when the operator didn't specify
// attestors (`-a`). If they passed -a, that's their exact set and we don't
// add to it. An explicit `--workload` overrides the default — "auto" forces
// detection even alongside -a, "manual" disables it.
func shouldAutoDetect(attestationsSet, workloadSet bool, workload string) bool {
	if workloadSet {
		return workload != "manual"
	}
	return !attestationsSet
}

// detectCatalogAttestors runs the catalog detection engine against the
// wrapped command (argv + env + working dir) and returns the attestor names
// to attach on top of whatever the operator configured. This is the single,
// data-driven detection path: every rule lives in a detector.yaml
// (argv_prefix / file_exists / env_set), not hardcoded in Go. It replaces
// the old marker-file probe — `.git/HEAD` still attaches git (the spine
// subject), `go build` / `go.mod` attaches go-build, and a tool only
// attaches its scanner when that tool actually runs (govulncheck fires on
// `argv_prefix: [govulncheck]`, never on a plain build).
//
// Each fired detector resolves to attestor(s):
//   - a plugin-backed detector (git, go-build, govulncheck, trivy, …) IS an
//     attestor — attach it by name.
//   - a detection-only catalog entry (syft, gosec, …) is not itself an
//     attestor; attach the format attestor(s) it feeds via emits_formats
//     (syft → sbom, gosec → sarif). A plugin detector whose pre-gate warned
//     and that declares emits_formats attaches those formats instead of
//     itself (semgrep without --json → sarif; detectedFormatsInstead).
//
// Names returned are merged with --attestations by the caller via dedupe;
// an operator's explicit choice is never silently dropped.
//
// traced is the run's --trace flag, which the traced predicate reads: a
// traced run attaches content-facts by default (its detector.yaml).
// runIsOffline reports whether the operator told this run to stay off the
// network: --offline, whatever --platform-url holds beside it, or
// --platform-url "".
func runIsOffline(cmd *cobra.Command, o *options.RunOptions) bool {
	return o.Offline || (cmd.Flags().Changed("platform-url") && o.PlatformURL == "")
}

// commandIsOffline is runIsOffline for any command, read from its flags: run,
// sign and verify all take --offline and --platform-url.
func commandIsOffline(cmd *cobra.Command) bool {
	if f := cmd.Flags().Lookup("offline"); f != nil {
		if on, _ := strconv.ParseBool(f.Value.String()); on {
			return true
		}
	}
	f := cmd.Flags().Lookup("platform-url")
	return f != nil && f.Changed && f.Value.String() == ""
}

func detectCatalogAttestors(argv []string, workdir string, traced, offline bool) []string {
	return detectCatalogAttestorsIn(argv, workdir, envSliceToMap(os.Environ()), traced, offline)
}

// DetectCatalogAttestorsIn is detectCatalogAttestors for an untraced run over
// an explicit environment, so a test can run the real detectors against a
// GitHub job's and a GitLab job's environment side by side.
func DetectCatalogAttestorsIn(argv []string, workdir string, env map[string]string) []string {
	return detectCatalogAttestorsIn(argv, workdir, env, false, false)
}

// DetectCatalogAttestorsOfflineIn is DetectCatalogAttestorsIn for an offline
// run (--offline or --platform-url ""), so a test can show what an offline
// run auto-attaches in a CI job's environment.
func DetectCatalogAttestorsOfflineIn(argv []string, workdir string, env map[string]string) []string {
	return detectCatalogAttestorsIn(argv, workdir, env, false, true)
}

func detectCatalogAttestorsIn(argv []string, workdir string, env map[string]string, traced, offline bool) []string {
	if len(argv) == 0 {
		return nil
	}
	if workdir == "" {
		if wd, err := os.Getwd(); err == nil {
			workdir = wd
		}
	}
	plan := detection.RunPrePlan(detection.PrePlan{
		Argv:   argv,
		Env:    env,
		Cwd:    workdir,
		Traced: traced,
		// Offline means no network (#24880): no metadata server is asked
		// where the run is, and no attestor whose detector is network: true
		// (a token, JWKS, forge API or package index fetch) is attached.
		Offline: offline,
	})
	return resolveDetectedAttestors(plan, registeredAttestorNames(), detection.Default())
}

// resolveDetectedAttestors maps fired detectors to the attestor names to
// attach. Pure (registry + registered-set injected) so it's unit-testable
// without a fully-linked plugin set. A fired detector that is itself a
// registered attestor attaches by name, unless detectedFormatsInstead says
// its pre-gate warned that the tool was not run in the attestor's native
// mode; a detection-only catalog entry attaches the format attestor(s) it
// declares via emits_formats.
func resolveDetectedAttestors(plan detection.PlanResult, registered map[string]bool, reg *detection.Registry) []string {
	var out []string
	seen := make(map[string]bool)
	add := func(name string) {
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	warned := warnedAttestors(plan)
	for _, f := range plan.Fire {
		if registered[f.Attestor] {
			formats, replaced := detectedFormatsInstead(f.Attestor, warned, reg)
			if !replaced {
				add(f.Attestor)
			}
			for _, fmtName := range formats {
				add(fmtName)
			}
			continue
		}
		if d, _, err := reg.Lookup(f.Attestor); err == nil && d != nil {
			for _, fmtName := range d.EmitsFormats {
				add(fmtName)
			}
		}
	}
	return out
}

// warnedAttestors is the set of detectors whose pre-gate warned in plan.
func warnedAttestors(plan detection.PlanResult) map[string]bool {
	warned := make(map[string]bool, len(plan.Warnings))
	for _, w := range plan.Warnings {
		warned[w.Attestor] = true
	}
	return warned
}

// detectedFormatsInstead reports whether a fired, registered attestor is
// replaced by the format attestors its own plugin detector declares. It is
// true exactly when that detector (not a detection-only catalog entry
// shadowing the name, as trivy's and go-build's do) declares emits_formats
// and its pre-gate warned. The warning is the detector's signal that the tool
// was not run in the attestor's native mode, so the attestor would find no
// report and soft-skip while the format the tool did write went unattested.
// semgrep is the case: without --json its SEMGREP_NO_JSON warning routes the
// run to sarif (docs/design/semgrep-attestor.md §1b). Attaching both is not
// an option, because a format attestor with nothing to read fails the run.
func detectedFormatsInstead(name string, warned map[string]bool, reg *detection.Registry) ([]string, bool) {
	if !warned[name] || reg == nil {
		return nil, false
	}
	d, ok, err := reg.Lookup(name)
	if err != nil || !ok || d == nil || d.DetectionOnly || len(d.EmitsFormats) == 0 {
		return nil, false
	}
	return d.EmitsFormats, true
}

// registeredAttestorNames is the set of attestor names linked into this
// binary. Used to distinguish a plugin-backed detector (whose name is an
// attestor) from a detection-only catalog entry (whose evidence is captured
// by a format attestor named in emits_formats).
func registeredAttestorNames() map[string]bool {
	entries := attestation.RegistrationEntries()
	m := make(map[string]bool, len(entries))
	for _, e := range entries {
		m[e.Name] = true
	}
	return m
}

// attestorExternalGenerators returns the external tool binaries whose
// output the named attestor records. cilock NEVER invokes these — the
// user's build command must run them; we only check PATH to warn the
// operator when an attestor will come out empty.
//
// The list is sourced entirely from the detection registry (the
// attestor's own detector.yaml plus the embedded catalog), so adding a
// tool is a YAML edit, not a code change. Two contributions are unioned:
//
//  1. Format attestors. The "sbom" attestor signs whatever syft / cdxgen /
//     bom produce; those catalog entries declare emits_formats: [sbom].
//     We collect the argv head of every registry entry that emits this
//     attestor's name as a format.
//  2. Tool-wrapper attestors. "trivy" wraps trivy, "go-build" wraps go,
//     "oci" recognizes docker save / skopeo copy / crane. We collect the
//     argv head from the attestor's own pre/post predicates.
//
// Empty result = self-contained attestor (git reads .git/, environment
// reads env vars — no external generator, so no PATH warning).
//
// Pre-flight intentionally trusts the registry over a hand-curated list:
// a generator cilock can't recognize at runtime is one whose absence is
// not worth warning about, since its output wouldn't be detected anyway.
func attestorExternalGenerators(name string) []string {
	reg := detection.Default()
	seen := make(map[string]struct{})
	var out []string
	add := func(bin string) {
		if bin == "" {
			return
		}
		if _, dup := seen[bin]; dup {
			return
		}
		seen[bin] = struct{}{}
		out = append(out, bin)
	}

	// (1) Every registry entry that emits this attestor's name as a format.
	all, _ := reg.LookupAll()
	for _, d := range all {
		for _, f := range d.EmitsFormats {
			if f == name {
				collectArgvHeads(d, add)
				break
			}
		}
	}
	// (2) The attestor's own detector predicates.
	if d, ok, err := reg.Lookup(name); err == nil && ok && d != nil {
		collectArgvHeads(d, add)
	}

	sort.Strings(out) // deterministic ordering for output + tests
	return out
}

// collectArgvHeads walks a detector's pre/post predicate trees and feeds
// the first token of every argv_prefix to add. The head token is the
// invoked binary (e.g. ["docker", "save"] -> "docker"); that is what
// pre-flight looks up on PATH.
func collectArgvHeads(d *detection.DetectorYAML, add func(string)) {
	var visit func(p *detection.Predicate)
	visit = func(p *detection.Predicate) {
		if p == nil {
			return
		}
		if len(p.ArgvPrefix) > 0 {
			add(p.ArgvPrefix[0])
		}
		for i := range p.AnyOf {
			visit(&p.AnyOf[i])
		}
		for i := range p.AllOf {
			visit(&p.AllOf[i])
		}
		visit(p.Not)
		visit(p.ExecObserved)
	}
	for _, g := range []*detection.GateBlock{d.Pre, d.Post} {
		if g != nil {
			visit(g.Match)
		}
	}
}

// attestorWorkspacePrereq reports the workspace file/dir path an
// attestor needs present in the workdir to produce any output. Empty
// = no workspace prerequisite. Pre-flight surfaces missing prereqs
// as warnings so operators don't wait for the build to complete
// before learning their attestor will fail.
func attestorWorkspacePrereq(name string) string {
	switch name {
	case "git":
		return ".git"
	}
	return ""
}

// preflightAttestorTooling inspects every attestor in the active set
// and emits one-line warnings for prerequisites the operator hasn't
// satisfied. Returns true if any warning was emitted — callers may
// surface the count in --validate-only output.
//
// Two checks per attestor:
//
//  1. External generator on PATH (sbom needs syft/cdxgen/bom,
//     govulncheck needs govulncheck, ...). The candidate list comes from
//     the detection registry; cilock never invokes the generator, the
//     user's build command must produce its output.
//  2. Workspace prereq present (git needs .git/, etc.).
//
// Warnings are non-fatal — the attestor itself decides whether the
// missing prereq is a soft-error (sbom) or a hard-error (git) at
// run time. Pre-flight just gives operators a heads-up so they can
// fix the gap before the build runs.
func preflightAttestorTooling(workdir string, attestors []string) (warned bool) {
	if workdir == "" {
		if cwd, err := os.Getwd(); err == nil {
			workdir = cwd
		}
	}
	for _, name := range attestors {
		// Workspace prereq check.
		if prereq := attestorWorkspacePrereq(name); prereq != "" {
			path := workdir + "/" + prereq
			if _, err := os.Stat(path); err != nil {
				log.Warnf("attestor %q will fail: workspace is missing %q (the attestor reads from it)", name, prereq)
				warned = true
			}
		}
		// External-generator check: if any candidate generator is on
		// PATH, the attestor has a chance of seeing its output.
		gens := attestorExternalGenerators(name)
		if len(gens) == 0 {
			continue
		}
		found := false
		var available []string
		for _, g := range gens {
			if _, err := execLookPath(g); err == nil {
				found = true
				available = append(available, g)
				break
			}
		}
		if !found {
			// Render the generator list once, comma-joined, to avoid the
			// double-bracketed `[[a b c]]` cosmetic bug the round-4 UX
			// test caught when %v stringified an already-formatted slice.
			gensList := strings.Join(gens, ", ")
			log.Warnf("attestor %q will produce no output: no generator found on PATH (looked for [%s]) — "+
				"this attestor RECORDS the output of an external tool; cilock does NOT invoke the generator. "+
				"Install one of those or drop the attestor from --attestations.",
				name, gensList)
			warned = true
			continue
		}
		_ = available
	}
	return warned
}

// mergeAttestorNames adds detected names into the operator's list,
// dropping duplicates while preserving the operator-supplied order
// first. Returns the merged list and a slice of names actually added
// (for the --validate-only report).
func mergeAttestorNames(operatorList, detected []string) (merged, added []string) {
	seen := make(map[string]struct{}, len(operatorList)+len(detected))
	for _, name := range operatorList {
		merged = append(merged, name)
		seen[name] = struct{}{}
	}
	for _, name := range detected {
		if _, ok := seen[name]; ok {
			continue
		}
		merged = append(merged, name)
		added = append(added, name)
		seen[name] = struct{}{}
	}
	return merged, added
}

// validateUserCommand checks that args[0] resolves on PATH (or as an
// absolute path). Returns a non-nil error if the resolution fails;
// the run.go caller decides whether to treat that as fatal or just
// a warning depending on --validate-only.
func validateUserCommand(args []string) error {
	if len(args) == 0 {
		return nil
	}
	cmd := args[0]
	// LookPath handles both bare names (resolves on PATH) and paths
	// (verifies existence + executable bit). No special-case needed.
	if _, err := execLookPath(cmd); err != nil {
		return fmt.Errorf("user command %q: %w", cmd, err)
	}
	return nil
}

// execLookPath is a tiny wrapper so the lookup can be mocked in tests.
// Kept as a var so tests can swap it.
var execLookPath = exec.LookPath

// applyHardeningProfile sets per-feature env defaults based on the
// named --hardening profile, leaving explicit operator env vars
// untouched. Recognised profiles:
//
//   - "off"      — fanotify off, fs-verity off, no require-zero-drops
//   - "standard": fanotify used when available (CILOCK_FANOTIFY=auto): when
//     the kernel refuses it, the run continues, warns, and records the gap in
//     summary.coverage (kind "fanotify-unavailable"); fs-verity opportunistic,
//     drops surfaced
//   - "strict"   — fanotify required, fs-verity required, drops fail
//
// standard used to seed CILOCK_FANOTIFY=1, which maybeStartFanotify treats as
// REQUIRED, so the default refused every run without CAP_SYS_ADMIN
// (unprivileged containers, and the documented setcap cap_bpf,cap_perfmon
// eBPF setup), contradicting the documented profile and making standard and
// strict identical for fanotify.
//
// requireZeroDrops is updated only when the operator didn't explicitly
// pass --require-zero-drops on the command line (changed=false).
// Operators can still pin individual env vars; the profile only seeds
// defaults via setEnvIfUnset.
//
// Phase 3 of #234.
func applyHardeningProfile(profile string, requireZeroDrops *bool, requireZeroDropsExplicit bool) error {
	switch profile {
	case "", "standard":
		setEnvIfUnset("CILOCK_FANOTIFY", "auto")
		setEnvIfUnset("CILOCK_FSVERITY", "auto")
		// standard: drops surfaced but not fatal (no override).
	case "off":
		setEnvIfUnset("CILOCK_FANOTIFY", "off")
		setEnvIfUnset("CILOCK_FSVERITY", "off")
		// off: drops are non-fatal (no override).
	case "strict":
		setEnvIfUnset("CILOCK_FANOTIFY", "1")
		setEnvIfUnset("CILOCK_FSVERITY", "1")
		if !requireZeroDropsExplicit {
			*requireZeroDrops = true
		}
	default:
		return fmt.Errorf("--hardening: unknown profile %q (valid: off, standard, strict)", profile)
	}
	return nil
}

// setEnvIfUnset sets an env var only when no value is already present.
// Used by applyHardeningProfile so explicit operator env vars take
// precedence over profile defaults.
func setEnvIfUnset(key, value string) {
	if _, present := os.LookupEnv(key); !present {
		_ = os.Setenv(key, value)
	}
}

// parseHashFlags turns --hashes names into digest values, keeping the
// gitoid and dirHash flags the name carries (#24607).
func parseHashFlags(names []string) ([]cryptoutil.DigestValue, error) {
	var hashes []cryptoutil.DigestValue
	for _, name := range names {
		dv, err := cryptoutil.DigestValueFromString(name)
		if err != nil {
			return nil, fmt.Errorf("failed to parse hash: %w", err)
		}
		hashes = append(hashes, dv)
	}
	return hashes, nil
}

// splitCaptureModeSuffix parses an optional `:backend` suffix from the
// --capture-mode value. Recognised: `trace:ebpf`, `trace:ptrace`,
// `trace:auto`, or `auto:ebpf|ptrace|auto` (auto mode can also pin the
// tracer backend explicitly). Empty backend means "no suffix supplied;
// commandrun chooses based on CILOCK_TRACE_MODE / its own default".
//
// Phase 2 of #234 — replaces CILOCK_TRACE_MODE as the canonical knob
// for the tracer backend; the env var still works but is now derived
// from --capture-mode.
func splitCaptureModeSuffix(s string) (mode, backend string) {
	idx := strings.IndexByte(s, ':')
	if idx < 0 {
		return s, ""
	}
	return s[:idx], s[idx+1:]
}

// retiredSwitches are the on/off environment switches cilock stopped reading,
// each with what cilock does now whatever its value. A run that still sets
// one says so once (design CLI-10: nothing disappears silently). An entry, and
// its `cilock help environment` row, goes once a GA release has carried it.
// Empty since 2026-12-11: CILOCK_DEV_DISABLE_SURVIVOR_WALK,
// CILOCK_FANO_IGNORE_ONCE, CILOCK_PTRACE_ASYNC_HASH and CILOCK_SETTLE_PROBE,
// retired 2026-11-30, warned from v4.11.0 through v4.15.0 and are gone.
var retiredSwitches = []struct{ name, now string }{}

// renamedSwitches are environment names cilock still reads under an old
// spelling, each with the name to set instead. A run that sets the old one says
// so once (design CLI-10); the old name is read for one minor release, then its
// entry moves to retiredSwitches.
var renamedSwitches = []struct{ old, now string }{
	{"CILOCK_DEV_BPF_REBUILD", "CILOCK_BPF_COMPILE"},
}

// warnRenamedSwitches names each old spelling the environment still sets.
func warnRenamedSwitches() {
	for _, s := range renamedSwitches {
		if _, set := os.LookupEnv(s.old); set {
			log.Warnf("%s is deprecated: set %s instead. The old name is read for one more minor release.", s.old, s.now)
		}
	}
}

// warnRetiredSwitches names each retired switch the environment still sets,
// an empty value included: empty was not "off" for either, and the name is
// what has to leave the caller's configuration.
func warnRetiredSwitches() {
	for _, s := range retiredSwitches {
		if _, set := os.LookupEnv(s.name); set {
			log.Warnf("%s is no longer read: %s", s.name, s.now)
		}
	}
}

// parseDisabledDefaultAttestors validates the --no-default-attestor values and
// returns them as a set. Empty entries are ignored (a bare flag is not a
// request to drop anything); an unrecognised name is an error rather than a
// silent no-op, so a typo can never quietly leave an attestor enabled.
//
// It also holds the refusal that gives applyNoDefaultAttestors its reason to
// exist: if the operator disables EVERY default attestor, the resulting
// collection would have no body to attest, so we refuse rather than mint an
// evidence-free bundle.
func parseDisabledDefaultAttestors(disabled []string) (map[string]struct{}, error) {
	disabledSet := make(map[string]struct{}, len(disabled))
	for _, name := range disabled {
		if name == "" {
			continue
		}
		known := false
		for _, k := range defaultAttestorNames {
			if k == name {
				known = true
				break
			}
		}
		if !known {
			return nil, fmt.Errorf("--no-default-attestor=%q: not a recognised default attestor (valid: %s)",
				name, strings.Join(defaultAttestorNames, ", "))
		}
		disabledSet[name] = struct{}{}
	}
	if len(disabledSet) >= len(defaultAttestorNames) {
		return nil, fmt.Errorf(
			"SECURITY: --no-default-attestor disables every always-on attestor (%s). "+
				"The resulting attestation collection would have no product or material evidence — "+
				"refusing to proceed. Drop one of the --no-default-attestor flags",
			strings.Join(defaultAttestorNames, ", "))
	}
	return disabledSet, nil
}

// warnDroppedDefaultAttestor emits the operator-facing warnings for one
// always-on attestor being dropped. It warns; it never refuses — the refusal
// for dropping ALL of them lives in parseDisabledDefaultAttestors.
func warnDroppedDefaultAttestor(name string) {
	log.Warnf("--no-default-attestor: dropping always-on attestor %q (operator override)", name)
	// Dropping material (or product) leaves the collection unable to
	// serve as a build step downstream: `cilock policy from-bundles`
	// build steps require BOTH material/v0.3 (inputs) and product/v0.3
	// (outputs) to wire + verify the chain. Spell out the consequence so
	// the operator isn't surprised when a from-bundles policy built on
	// this bundle won't verify.
	if name == material.Name || name == product.Name {
		log.Warnf("--no-default-attestor: build-step policies require material/v0.3 + product/v0.3; "+
			"a `cilock policy from-bundles` build step built from this bundle (missing %s/v0.3) won't verify end-to-end.", name)
	}
	// Dropping product specifically is usually a size decision, and it
	// is the wrong lever for that job. Material records what went IN;
	// product is the only record of what the run PRODUCED, so a bundle
	// without it cannot answer "what did this build emit?" at all — the
	// question attestation exists to answer. Trading that away to avoid
	// walking a node_modules tree spends evidence to buy seconds.
	//
	// So the warning names the cheaper lever rather than only
	// disapproving: narrowing the capture keeps the record and skips the
	// bytes. A message that says "this is discouraged" and stops sends
	// the reader straight back to the flag.
	//
	// SINGULAR "a single ... glob" is load-bearing, not style. The flag
	// is a registry.StringConfigOption, bound by cmd.Flags().String
	// (cilock/internal/options/options.go) — pflag semantics are
	// last-one-wins, so repeating it applies only the final occurrence
	// while parsing cleanly and reporting nothing. Advising a repeat
	// would hand the operator a silent no-op. Several trees go in one
	// pattern via brace alternation, and the `{**/,}` prefix is required
	// to match a top-level directory: `**/node_modules/**` alone matches
	// nothing at the root of the working directory (measured).
	//
	// The example names DEPENDENCY trees only. It deliberately does not
	// say `dist` or `target`, the way the material-oriented advice in
	// attestation/archivista/size_advice.go does: build output is
	// exactly what the product attestor exists to record, so an example
	// that excluded it would teach the reader to drop their own
	// deliverable — the failure this warning is here to prevent.
	if name == product.Name {
		log.Warnf("--no-default-attestor product: the bundle will carry no record of what the build produced — " +
			"material attests the inputs, product is the only attestation of the outputs, and nothing downstream " +
			"can recover it. If the goal is a smaller envelope, measure first: product records only what the run " +
			"actually emitted and is usually a tiny share of the bytes. To shrink it, keep the attestor and narrow " +
			"what it captures with a single --attestor-product-exclude-glob (the flag takes ONE pattern; repeating " +
			"it silently keeps only the last). Brace alternation covers several dependency trees at once, e.g. " +
			"--attestor-product-exclude-glob '{**/,}{node_modules,.venv}/**' — exclude dependencies, not build output.")
	}
}

// applyNoDefaultAttestors removes the operator-disabled always-on attestors
// from base, warning on each drop. It refuses (via
// parseDisabledDefaultAttestors) when the user disables every default attestor
// — the attestation collection would have no body to attest.
func applyNoDefaultAttestors(base []attestation.Attestor, disabled []string) ([]attestation.Attestor, error) {
	if len(disabled) == 0 {
		return base, nil
	}
	disabledSet, err := parseDisabledDefaultAttestors(disabled)
	if err != nil {
		return nil, err
	}
	out := make([]attestation.Attestor, 0, len(base))
	for _, a := range base {
		if _, drop := disabledSet[a.Name()]; drop {
			warnDroppedDefaultAttestor(a.Name())
			continue
		}
		out = append(out, a)
	}
	return out, nil
}

// prepareRunInputs settles what a run needs before anything runs. The
// attestation size limit is resolved (flag > env > 4 MiB) up front, so a
// malformed value refuses before a long build rather than after; it is
// enforced at signing time. --pushgate-demo stands for a set of flags and is
// applied before the platform defaults so they count as given. The returned
// func removes the demo's key file; call it when the run ends.
func prepareRunInputs(cmd *cobra.Command, o *options.RunOptions) (func(), error) {
	if err := resolveRunLimits(cmd, o); err != nil {
		return func() {}, err
	}
	return o.ApplyPushgateDemo(cmd, cmd.ErrOrStderr())
}

// resolveRunLimits settles every size limit a run or attest applies, flag >
// env > default, before anything runs (docs: the "Large builds" guide).
func resolveRunLimits(cmd *cobra.Command, o *options.RunOptions) error {
	limit, err := resolveMaxAttestationBytes(cmd, o.MaxAttestationBytes)
	if err != nil {
		return err
	}
	o.MaxAttestationBytes = options.ByteSize(limit)
	n, set, err := options.ResolveMaxProductsEnv(cmd, os.Getenv)
	if err != nil {
		return err
	}
	if set {
		o.MaxProductsFromEnv = &n
	}
	return nil
}

//nolint:funlen,gocognit // RunCmd composes flag registration + pre-flight gates inline; refactoring would split closely-related code
func RunCmd() *cobra.Command {
	o := options.RunOptions{
		AttestorOptSetters:       make(map[string][]func(attestation.Attestor) (attestation.Attestor, error)),
		SignerOptions:            options.SignerOptions{},
		KMSSignerProviderOptions: options.KMSSignerProviderOptions{},
	}

	cmd := &cobra.Command{
		Use:   "run [cmd]",
		Short: "Runs the provided command and records attestations about the execution",
		Long: `Runs the provided command and records attestations about the execution.

Platform & trust:
  By default cilock targets the hosted TestifySec platform
  (https://platform.testifysec.com) for keyless Fulcio signing, RFC 3161
  timestamps, and Archivista attestation storage — the Fulcio, TSA, and
  Archivista URLs are all derived from --platform-url. Run 'cilock login' to
  authenticate to the hosted platform. To bring your own infrastructure instead,
  override the providers individually: --signer-* selects a key provider,
  --timestamp-servers a timestamper, and --archivista-server attestation
  storage. Pass --offline to run fully offline (no platform, no TSA).
  Additional key/signer providers can be compiled in; see
  https://github.com/aflock-ai/rookery/blob/main/docs/signers.md.

Evidence defaults:
  The evidence profile is compiled into this binary, independent of login.
  Stock compact builds keep every material and product detail: inline in the signed
  collection when the predicate fits the inline budget, otherwise in a signed
  companion file (nothing is dropped). Duplicate-content paths use companions too.
  Without --outfile, companions select a persistent cilock evidence directory.
  Compact builds refuse existing evidence files instead of overwriting them.
  Companions upload before the collection when Archivista is enabled.
  --material-manifest always writes the material companion; --material-manifest=false
  omits material details. --upload-inventories=false keeps companions local.
  Offline runs without an enabled store keep companions local.
  Legacy builds keep the previous inline and material-manifest behavior.

Exit-code policy (finding #221):
  Attestor errors are split into two classes:

  Fatal (exit 70, or the wrapped command's own exit code when it exited
  non-zero; logged under "Errors:")
    - signer failure
    - command exited non-zero
    - --trace requested on a platform that doesn't support tracing
    - output path inaccessible / key parse failed
    - any other attestor contract violation

  Soft  (exit 0, logged under "Warnings:")
    - sbom: no products to attest / no SBOM file found
    - go-build: no Go binaries among products
    - any attestor that ran successfully but had nothing to do
    - any attestor auto-detection attached (not named with -a) that failed;
      pass -a <name> to make its failure fatal

  CI should gate on cilock's exit code: only a fatal class produces
  a non-zero exit.

  A fatal attestor failure signs and writes nothing: no collection, no
  exported attestation, no companion, no upload. A collection without that
  attestor would be signed evidence for a step that did not complete. Soft
  failures are named in the collection's failedattestors and signed.

  A non-zero command exit is fatal for cilock's exit status but not for the
  evidence: the envelope is still signed, written to --outfile and uploaded
  when Archivista is enabled, with command-run/v0.2 carrying the real exit
  code, so a policy rule on input.exitcode can deny the run and print its
  remediation. --ignore-command-exit-code makes cilock exit 0 in that case;
  the recorded exit code is unchanged.`,
		Example: `  # Wrap a build, sign with a local key, capture Go build provenance
  cilock run --step build -k cosign.key --workload manual -a environment,git,go-build -o build.att.json -- go build ./...

  # Wrap any command, signing it with just the environment attestor
  cilock run --step unit-test -k cosign.key --workload manual -a environment -o test.att.json -- go test ./...

  # On Linux, add -r/--trace to capture file + network materials via eBPF
  # (falls back to ptrace). --enable-archivista stores the result remotely.`,
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := preflightRunArgs(cmd, &o, args); err != nil {
				return err
			}
			// Compiled representation errors must refuse before identity resolution
			// can contact any platform or execute the wrapped command.
			if _, _, err := config.EvidenceDefaults(); err != nil {
				return err
			}
			demoCleanup, err := prepareRunInputs(cmd, &o)
			if err != nil {
				return err
			}
			defer demoCleanup()
			// Inside a launch the node signs; this routes the run offline.
			ns, err := openNodeSigner(cmd, &o)
			if err != nil {
				return err
			}
			// Apply platform-derived defaults (archivista, TSA URLs) for any
			// flags not explicitly set by the user.
			o.ResolvePlatformDefaults(cmd)
			if o.UploadInventories && !o.ArchivistaOptions.Enable {
				return fmt.Errorf("--upload-inventories requires --enable-archivista")
			}
			// The enrolled-agent signing path fails closed: a refused credential
			// exchange must end the command, never continue on the human session.
			if err := o.AgentIdentityError(); err != nil {
				return err
			}

			// Say which retired switches are still set, then translate
			// --diagnose into the single CILOCK_DIAGNOSE env var that
			// downstream subpackages read.
			warnRetiredSwitches()
			warnRenamedSwitches()
			if o.Diagnose {
				_ = os.Setenv("CILOCK_DIAGNOSE", "1")
			}

			// Apply --hardening profile defaults BEFORE any attestor runs.
			// Per-feature env vars still win — applyHardeningProfile only
			// sets defaults via setEnvIfUnset. Profile also seeds the
			// --require-zero-drops gate when --hardening=strict.
			if err := applyHardeningProfile(o.Hardening, &o.RequireZeroDrops, cmd.Flags().Changed("require-zero-drops")); err != nil {
				return err
			}

			// Attestor auto-detection: run the catalog detection engine
			// against the wrapped command and merge the attestors it matches
			// into the --attestations list. All detection rules live in
			// detector.yaml (argv_prefix / file_exists / env_set) — there is
			// no hardcoded marker probe anymore.
			//
			// Default: auto-detect ONLY when the operator didn't specify
			// attestors. If they passed -a, that's their exact set — we
			// don't second-guess it. An explicit --workload always wins
			// over this default (--workload=auto forces detection even
			// alongside -a; --workload=manual disables it).
			autoDetect := shouldAutoDetect(
				cmd.Flags().Changed(flagAttestations),
				cmd.Flags().Changed("workload"),
				o.Workload,
			)
			o.AttestationsDefaulted = !cmd.Flags().Changed(flagAttestations)
			var detectedNames []string
			if autoDetect {
				probed := detectCatalogAttestors(args, o.WorkingDir, o.Tracing, runIsOffline(cmd, &o))
				var merged []string
				merged, detectedNames = mergeAttestorNames(o.Attestations, probed)
				o.Attestations = merged
				o.AutoAddedAttestations = detectedNames
			}

			// Infer --step from the wrapped command when the operator didn't
			// set one: the detection engine matches the argv to a tool, and
			// the tool's lexicon category becomes the step name. Unknown or
			// ambiguous commands get an actionable diagnostic and a hard
			// error — cilock will not silently guess the routing key the
			// policy verifier binds evidence by.
			if o.StepName == "" {
				if err := inferStepName(&o, args); err != nil {
					return err
				}
			}

			// Validate the user command resolves before doing the real run.
			// Soft warning when --validate-only is off; hard exit when on.
			cmdErr := validateUserCommand(args)

			// Pre-flight: warn the operator about attestors whose
			// prerequisites aren't satisfied (no .git/ for git; no SBOM
			// generator on PATH for sbom; no govulncheck binary on PATH;
			// etc.). cilock never invokes these tools — the warnings let
			// operators install them OR drop the attestor before the
			// build runs and produces an empty attestation.
			preflightWarned := preflightAttestorTooling(o.WorkingDir, o.Attestations)

			if o.ValidateOnly {
				writeRunPreflight(o, detectedNames, cmdErr, preflightWarned)
				return nil
			}
			if cmdErr != nil {
				// Non-fatal in normal mode — the user command may be a
				// shell builtin, a wrapper, or come from a PATH the
				// subprocess will set up. Print and continue.
				log.Warnf("%v", cmdErr)
			}

			return signAndRun(cmd, &o, args, ns)
		},
		Args: cobra.ArbitraryArgs,
	}

	o.AddFlags(cmd)
	o.AddPushgateDemoFlag(cmd)
	addRemoteFlag(cmd, &o)
	return cmd
}

// signAndRun runs the command through the node's signer when ns is set,
// otherwise through the start gates and the signers the flags select.
func signAndRun(cmd *cobra.Command, o *options.RunOptions, args []string, ns *nodeSigner) error {
	if ns != nil {
		return runRunWith(cmd.Context(), *o, args, map[string]bool{
			flagAttestorProductIncludeGlob: cmd.Flags().Changed(flagAttestorProductIncludeGlob),
		}, nil, ns)
	}
	if err := preRunGates(cmd, o); err != nil {
		return err
	}

	signerProviders := providersFromFlags("signer", cmd.Flags())
	// The refresher is what keeps a long wrapped command from outliving
	// its signing identity: the certificate is already deferred to first
	// signature, and this re-mints the token that buys it at the same
	// moment. Nil for CI, offline, local-key and explicit-token runs.
	signers, err := loadRunSigners(cmd.Context(), o, signerProviders)
	if err != nil {
		return withExit(exitConfig, fmt.Errorf("failed to load signers: %w", err))
	}

	// Capture which registry-derived flags the operator
	// explicitly set on the command line. The product
	// attestor's precedence table treats a user-set
	// --attestor-product-include-glob as a rescue signal
	// that overrides default cache classification; without
	// the Changed() bit we can't distinguish "user typed *"
	// from "default *". cobra is the only layer that has
	// this signal.
	userSetFlags := map[string]bool{
		flagAttestorProductIncludeGlob: cmd.Flags().Changed(flagAttestorProductIncludeGlob),
	}

	return runRun(cmd.Context(), *o, args, userSetFlags, signerProviders, signers...)
}

// preRunGates runs the fail-closed checks that must refuse BEFORE the wrapped
// command executes, in order. Each needs only what ResolvePlatformDefaults
// already established, so a misconfigured pipeline wastes no build time and
// the refusal is unambiguous.
func preRunGates(cmd *cobra.Command, o *options.RunOptions) error {
	// A retired G1 shim's session key file: refuse before anything runs or
	// signs (alps2-node-signer.md section 7.1).
	if err := refuseStaleSessionKeyFile(); err != nil {
		return err
	}
	// First-run identity gate: a brand-new operator with no `cilock login`,
	// no local --signer-* key, and no ambient CI OIDC identity would
	// otherwise dead-end inside Fulcio signer construction with an opaque
	// error ("failed to load any signers" / "no token provided") and never
	// run the wrapped command. Catch it here with an actionable message that
	// names 'cilock login'. Stands down for every path that CAN sign (local
	// key, explicit token, CI ambient OIDC, logged-in session, --offline).
	if err := o.PreflightIdentity(cmd); err != nil {
		return err
	}
	// Fail-closed evidence gate: a run that signs as a stored platform
	// principal but would store nothing must not exit 0 — the exit code is
	// what the next push is gated on (incident 2026-09-02). Refuse here,
	// before the build, unless the operator explicitly passed
	// --enable-archivista=false.
	if err := o.EnforceEvidenceStorage(cmd); err != nil {
		return err
	}
	// Fail-closed product-binding gate: when platform-authenticated, resolve
	// the repository's product and HARD FAIL before the build runs if it maps
	// to zero or multiple products (so no unlinkable evidence is produced).
	// Not-authenticated / opt-out / endpoint-unavailable proceed.
	if err := o.EnforcePlatformBinding(cmd); err != nil {
		return err
	}
	// Advisory, never a refusal: evidence signed into one tenant is invisible
	// to a gate in another, so say so before the build rather than after the
	// push is refused (#11995).
	warnPushTenantMismatch(cmd.Context(), cmd.ErrOrStderr(), o.ResolvedAgentTenantID())
	return nil
}

func runRun(ctx context.Context, ro options.RunOptions, args []string, userSetFlags map[string]bool, signerProviders map[string]struct{}, signers ...cryptoutil.Signer) error {
	return runRunWith(ctx, ro, args, userSetFlags, signerProviders, nil, signers...)
}

// humanSignerOptions records on the context that the run signs only through
// the --human browser login. Only that signer counts: inside a launch the
// node signs, and without --human an agent, a key or a login session does.
func humanSignerOptions(human bool, ns *nodeSigner) []attestation.AttestationContextOption {
	if human && ns == nil {
		return []attestation.AttestationContextOption{attestation.WithHumanSigner()}
	}
	return nil
}

// runRunWith is runRun with an optional node signer: non-nil, the node signs
// every statement in place of signers and timestampers, and the collection
// carries this launch's launch-receipt subject.
func runRunWith(ctx context.Context, ro options.RunOptions, args []string, userSetFlags map[string]bool, signerProviders map[string]struct{}, ns *nodeSigner, signers ...cryptoutil.Signer) error { //nolint:gocognit,gocyclo,funlen
	// A recorder that is not a command-run tracer (seccomp-notify) is refused
	// before any signer, path or attestor is looked at.
	if _, backend := splitCaptureModeSuffix(ro.CaptureMode); backend != "" {
		if err := commandrun.RejectNonTracerBackend(backend); err != nil {
			return fmt.Errorf("--capture-mode: %w", err)
		}
	}
	if err := validateTestCache(ro, args); err != nil {
		return err
	}
	compact, inlineBytes, err := config.EvidenceDefaults()
	if err != nil {
		return err
	}
	if err := refuseTakenEvidencePaths(ro.OutFilePath, compact); err != nil {
		return withExit(exitCantCreat, err)
	}
	if err := checkWorkingDir(ro.WorkingDir); err != nil {
		return err
	}
	if ro.UploadInventories && !ro.ArchivistaOptions.Enable {
		return fmt.Errorf("--upload-inventories requires --enable-archivista")
	}
	if ns == nil {
		if err := checkSignerCount(len(signers), ro.Countersign); err != nil {
			return err
		}
	}
	if w := stepNameWarning(ro.StepName); w != "" {
		log.Warnf("%s", w)
	}

	timestampers := newTimestampers(ro.TimestampServers, ro.TimestampAllowHTTP)

	// Keep generic constructors legacy and create fresh instances per run.
	// Compiled representation options are applied after registry setters below.
	defaults := []attestation.Attestor{product.New(), material.New(material.WithManifest(ro.MaterialManifest))}
	attestors, err := applyNoDefaultAttestors(defaults, ro.NoDefaultAttestors)
	if err != nil {
		return err
	}
	// Under --json the wrapped command's stdout must NOT leak onto the
	// parent's stdout — stdout is reserved for the single structured result
	// object. WithSilent(true) drops commandrun's default os.Stdout/os.Stderr
	// writers; the WithOutputWriters([]io.Writer{os.Stderr}) attestation opt
	// below then re-attaches os.Stderr so the command's output is still
	// visible (on stderr) and still captured into the attestation. Nothing is
	// lost — only the destination of the passthrough changes.
	jsonOutput := ro.OutputJSON()
	scriptCapture, err := commandrun.ParseScriptCaptureMode(ro.ScriptCapture)
	if err != nil {
		return fmt.Errorf("--script-capture: %w", err)
	}
	var testCache *testCachePlan
	if len(args) > 0 {
		cmdOpts := []commandrun.Option{
			commandrun.WithCommand(args),
			commandrun.WithTracing(ro.Tracing),
			commandrun.WithIgnoreExitCode(ro.IgnoreCommandExitCode),
			commandrun.WithPrewalkSkipDirs(ro.PrewalkSkipDirs),
			commandrun.WithPrewalkIncludeDirs(ro.PrewalkIncludeDirs),
			commandrun.WithRequireZeroDrops(ro.RequireZeroDrops),
			commandrun.WithHardeningStrict(ro.Hardening == "strict"),
			commandrun.WithScriptCapture(scriptCapture),
			commandrun.WithTraceFileContent(ro.TraceFileContent),
			commandrun.WithInheritCIOIDCCredentials(ro.InheritCIOIDCCredentials),
			commandrun.WithWithholdSignerCredentials(signerReadsEnvCredentials(signerProviders)),
		}
		if jsonOutput {
			cmdOpts = append(cmdOpts, commandrun.WithSilent(true))
		}
		testCache, cmdOpts = attachTestCache(ro, args, cmdOpts)
		attestors = append(attestors, commandrun.New(cmdOpts...))
	}
	if ro.Remote != "" {
		if err := refuseRemoteInLaunch(ns != nil); err != nil {
			return err
		}
		remote, err := newRemoteAttestor(ro)
		if err != nil {
			return err
		}
		attestors = append(attestors, remote)
	}

	// Every attestor name reaches the registry through this loop, whatever
	// produced it (-a, detection, --pushgate-demo), so a retired name is
	// rewritten here, once, before the dedupe below compares att.Name()
	// (#11397): -a secretscan -a cred-leak builds one attestor.
	resolvedNames, retired := options.ResolveDeprecatedAttestorNames(ro.Attestations)
	for _, old := range retired {
		log.Warnf("%s", options.DeprecatedAttestorNameWarning(old, options.DeprecatedAttestorNames[old]))
	}
	ro.Attestations = resolvedNames

	for _, a := range ro.Attestations {
		if a == attestorCommandRun {
			log.Warnf("'command-run' is a builtin attestor and cannot be called with --attestations flag")
			continue
		}

		duplicate := false
		for _, att := range attestors {
			if a != att.Name() {
			} else {
				log.Warnf("Attestor %s already declared, skipping", a)
				duplicate = true
				break
			}
		}

		if !duplicate {
			attestor, err := attestation.GetAttestor(a)
			if err != nil {
				var notFound attestation.ErrAttestorNotFound
				if errors.As(err, &notFound) {
					return attestorNotFoundError(err, ro.Attestations)
				}
				return fmt.Errorf("failed to create attestor: %w", err)
			}
			attestors = append(attestors, attestor)
		}
	}

	for i, attestor := range attestors {
		setters, ok := ro.AttestorOptSetters[attestor.Name()]
		if !ok {
			continue
		}

		updated, err := registry.SetOptions(attestor, setters...)
		if err != nil {
			return fmt.Errorf("failed to set attestor option for %v: %w", attestor.Type(), err)
		}
		attestors[i] = updated
	}
	checkpoint := sessionCheckpoint(ctx, ro, attestors)
	attestors = withSessionCheckpoint(attestors, checkpoint.attestor())
	outcome := collectionUnwritten // no write of the collection carrying the checkpoint was tried
	defer func() { checkpoint.resolve(outcome) }()
	if ro.MaxProductsFromEnv != nil {
		for _, a := range attestors {
			if p, ok := a.(*product.Attestor); ok {
				product.WithMaxProducts(*ro.MaxProductsFromEnv)(p)
			}
		}
	}
	if compact {
		for _, a := range attestors {
			switch a := a.(type) {
			case *material.Attestor:
				// Retention selects the modern inventory, never a legacy export
				// (including the confirmed-empty capture case).
				material.WithManifest(false)(a)
				switch {
				case !ro.MaterialManifest:
					// Explicit --material-manifest=false: the only way details are omitted.
					material.WithCompactInventory(false)(a)
				case ro.MaterialManifestExplicit:
					material.WithCompactInventory(true)(a)
				default:
					// Like products: inline within the budget, else a signed companion.
					material.WithInlineInventoryBytes(inlineBytes)(a)
				}
			case *product.Attestor:
				product.WithCompactInventory(inlineBytes)(a)
			}
		}
	}

	// Stamp user-intent flags on the product attestor AFTER the
	// registry option setters have run. The registry layer only sees
	// flag values, not whether the value came from the operator or
	// the default. The precedence table in product.Attest needs the
	// Changed() bit to decide whether to treat the include-glob as a
	// rescue signal (operator intent) or just a filter (default).
	if userSetFlags[flagAttestorProductIncludeGlob] {
		for i, attestor := range attestors {
			prod, ok := attestor.(*product.Attestor)
			if !ok {
				continue
			}
			product.WithIncludeGlobUserIntent(true)(prod)
			attestors[i] = prod
		}
	}

	roHashes, err := parseHashFlags(ro.Hashes)
	if err != nil {
		return err
	}

	for _, dirHashGlobItem := range ro.DirHashGlobs {
		_, err := glob.Compile(dirHashGlobItem)
		if err != nil {
			return fmt.Errorf("failed to compile glob: %v", err)
		}
	}

	// Build attestation context options.
	//
	// Phase 2: --capture-mode accepts an optional tracer-backend suffix
	// `:ebpf|:ptrace|:auto` (e.g. `trace:ebpf`). The suffix selects the
	// commandrun tracer backend by setting CILOCK_TRACE_MODE before any
	// attestor runs. Without a suffix, behavior is the same as before
	// (commandrun's own auto-fallback applies).
	baseCaptureMode, traceBackend := splitCaptureModeSuffix(ro.CaptureMode)
	captureMode := attestation.CaptureMode(baseCaptureMode)
	if err := captureMode.Validate(); err != nil {
		return fmt.Errorf("--capture-mode: %w", err)
	}
	if traceBackend != "" {
		if captureMode != attestation.CaptureTrace && captureMode != attestation.CaptureAuto {
			return fmt.Errorf("--capture-mode: backend suffix %q is only meaningful with capture-mode=trace or =auto, not %q", traceBackend, baseCaptureMode)
		}
		_ = os.Setenv("CILOCK_TRACE_MODE", traceBackend)
	}
	attestationOpts := []attestation.AttestationContextOption{
		attestation.WithWorkingDir(ro.WorkingDir),
		attestation.WithHashes(roHashes),
		attestation.WithDirHashGlob(ro.DirHashGlobs),
		attestation.WithCaptureMode(captureMode),
		attestation.WithCachePatternOptions(attestation.CachePatternOptions{
			Add:                ro.CacheAddPatterns,
			Allow:              ro.CacheAllowPatterns,
			DisableDefaults:    ro.CacheDisableDefaults,
			DisableSystemQuery: ro.CacheDisableEnvProbe,
		}),
	}
	// In JSON mode, re-route the wrapped command's stdout+stderr to the
	// parent's stderr (paired with commandrun.WithSilent above) so the
	// command's output stays visible but stdout is reserved for the JSON
	// result object.
	if jsonOutput {
		attestationOpts = append(attestationOpts, attestation.WithOutputWriters([]io.Writer{os.Stderr}))
	}

	if ro.EnvFilterSensitiveVars {
		attestationOpts = append(attestationOpts, attestation.WithEnvFilterVarsEnabled())
	}
	if ro.EnvDisableSensitiveVars {
		attestationOpts = append(attestationOpts, attestation.WithEnvDisableDefaultSensitiveList())
	}
	if len(ro.EnvAddSensitiveKeys) > 0 {
		attestationOpts = append(attestationOpts, attestation.WithEnvAdditionalKeys(ro.EnvAddSensitiveKeys))
	}
	if len(ro.EnvAllowSensitiveKeys) > 0 {
		attestationOpts = append(attestationOpts, attestation.WithEnvExcludeKeys(ro.EnvAllowSensitiveKeys))
	}
	if len(ro.EnvCaptureAllowlist) > 0 {
		attestationOpts = append(attestationOpts, attestation.WithEnvCaptureAllowlist(ro.EnvCaptureAllowlist))
	}
	attestationOpts = append(attestationOpts, humanSignerOptions(ro.Human, ns)...)

	subjectOrder, additionalSubjects, err := parseSubjectFlagsOrdered(ro.Subjects)
	if err != nil {
		return fmt.Errorf("failed to parse --subjects: %w", err)
	}

	if ns != nil {
		// Set last, so the receipt sign.info named replaces any --subjects
		// entry of the same name.
		receipt, err := ns.receiptSubject()
		if err != nil {
			return err
		}
		if additionalSubjects == nil {
			additionalSubjects = map[string]cryptoutil.DigestSet{}
		}
		additionalSubjects[nodeevidence.SubjectLaunchReceipt] = receipt
		subjectOrder = append([]string{nodeevidence.SubjectLaunchReceipt}, subjectOrder...)
	}
	if err := refuseRemoteOutputAttestors(ro, attestors); err != nil {
		return err
	}
	runOpts := []workflow.RunOption{
		workflow.RunWithAttestors(attestors),
		workflow.RunWithAttestationOpts(attestationOpts...),
		workflow.RunWithMaxStatementBytes(int(ro.MaxAttestationBytes)),
		// Softened before the workflow decides whether it may sign: a
		// failure demoted to a warning does not stop the collection (#25423).
		// Both rewrite agg's legs in place; their return is agg itself.
		workflow.RunWithSoftenLegs(func(agg *workflow.AttestorRunErrors) {
			_ = softenAutoAddedLegs(agg, ro.AutoAddedAttestations)
			_ = softenDefaultGitWithoutRepo(agg, ro.AttestationsDefaulted)
		}),
	}
	if ns != nil {
		// A detached inventory goes to the node too, bound to the same receipt.
		runOpts = append(runOpts, workflow.RunWithEnvelopeSigner(ns.sign),
			workflow.RunWithCompanionSubjects(map[string]cryptoutil.DigestSet{nodeevidence.SubjectLaunchReceipt: additionalSubjects[nodeevidence.SubjectLaunchReceipt]}))
	} else {
		runOpts = append(runOpts, workflow.RunWithSigners(signers...), workflow.RunWithTimestampers(timestampers...))
	}
	if len(additionalSubjects) > 0 {
		runOpts = append(runOpts, workflow.RunWithAdditionalSubjects(additionalSubjects), workflow.RunWithSubjectOrder(subjectOrder))
	}

	results, runErr := workflow.RunWithExports(ro.StepName, runOpts...)
	if testCache != nil {
		testCache.finish(findCommandRun(attestors), runErr, os.Stderr)
	}
	// A statement over --max-attestation-bytes is the one error that must
	// NOT fall through to the write-what-we-have path below: the refused
	// statement was never signed, and any sibling envelope already signed in
	// the same run (an exported attestor, a companion) must not be written or
	// uploaded either, or the evidence store gets half a run that looks whole.
	var tooLarge *workflow.StatementTooLargeError
	if errors.As(runErr, &tooLarge) {
		return refuseOversizedRun(tooLarge, ro.OutFilePath)
	}
	// An attestor failed without recordable evidence: the workflow signed
	// nothing, so nothing is written or uploaded (#25423).
	var partial *workflow.PartialRunError
	if errors.As(runErr, &partial) {
		return refusedPartialRun(partial, attestors)
	}
	// Every other failure left signed results: write them first (e.g.
	// secretscan findings under --attestor-secretscan-fail-on-detection, a
	// non-zero command exit), then return the error, so the evidence of what
	// the run detected is kept.
	if runErr != nil && len(results) == 0 {
		return runErr
	}

	// Empty-bundle warning. After the run completes, if the operator
	// wrapped a successful command but every traced write was filtered
	// out by cache classification or product globs, the signed
	// envelope will contain no binary subject. That's almost always a
	// misconfiguration — typical case: build output landed under
	// /tmp/** (a default cache pattern) and the operator didn't pass
	// --cache-allow-pattern or --attestor-product-include-glob to
	// rescue it. Surfacing this before sign-and-write turns a silent
	// failure into a loud one. (Fixes blind Linux UX test Bug 1.)
	warnEmptyProductBundle(attestors)

	// The enforcing form of the warning above, for callers that told us this
	// step exists to prove which artifact it produced. It runs BEFORE the
	// envelope is written or uploaded, so a collection with no product subject
	// never reaches a file or Archivista. It deliberately does NOT stand down
	// when the wrapped command failed: a failed command is exactly the case
	// that leaves the product set empty, and cilock stores evidence for failed
	// runs too — which is how a subjectless collection ends up in the evidence
	// store looking like a completed build.
	if ro.RequireProducts {
		if err := requireProductSubject(attestors); err != nil {
			if runErr != nil {
				return fmt.Errorf("%w; the wrapped run also failed: %w", err, runErr)
			}
			return err
		}
	}
	if err := requireProductPaths(attestors, ro.RequireProductPaths, ro.WorkingDir); err != nil {
		if runErr != nil {
			return fmt.Errorf("%w; the wrapped run also failed: %w", err, runErr)
		}
		return err
	}

	// Capture-completeness warning. Each attestor's detector.yaml contract can
	// declare that a subject SHOULD be captured (always, or when a documented
	// precondition holds). Compare that against what the attestors actually
	// emitted and TELL the user about the delta — with the remedy — instead of
	// exiting 0 and letting them discover months later that their evidence is
	// unfindable by the identifier they'd actually search with. Advisory only:
	// this never changes the exit code.
	captureReport := collectCaptureGaps(attestors, runErr, additionalSubjects)
	warnCaptureGaps(captureReport)

	summary := buildRunSummary(ro, args, attestors, results, signerProviders, "", runErr)
	// From here a write is tried: a panic inside it leaves the outcome unknown.
	outcome = collectionUnknown
	storageErr := persistRunResults(ctx, &ro, results, summary, compact)
	// A written collection (whether or not the wrapped command succeeded)
	// makes its head the next action's previous. A failed write may still
	// have published it (an upload stored but unacknowledged): unknown.
	outcome = collectionWritten
	if storageErr != nil {
		outcome = collectionUnknown
	}
	if storageErr == nil && ro.OutFilePath != "" {
		// Shadow-mode detection: with CILOCK_DETECTION_SIDECAR=1, emit <outfile>.detection.json with the
		// pre-gate plan. This is informational only — it does NOT change
		// which attestors fired in this run. Verifiers may inspect the
		// sidecar to see what cilock *would* have auto-selected. Errors
		// are non-fatal: the signed attestation is the real artifact.
		if err := emitDetectionSidecar(ro.OutFilePath, args, ro.Tracing); err != nil {
			log.Debugf("detection sidecar emit failed (non-fatal): %v", err)
		}
	}

	// Report the run result. The human-readable self-explaining summary
	// always goes to stderr (alongside logr); --json additionally emits the
	// single structured result object to stdout. Built from data already in
	// scope — no extra server round-trips. Emitted before the deferred error
	// return so the summary is present even when an attestor fails.
	// Report standards without self-certification. SLSA Build levels require an
	// assessment of the producer and build platform; ALPS levels require an
	// independent verifier of identity and boundary evidence. This local producer
	// summary records observations and leaves both levels unassigned.
	// Classify once: classifyAttestorRunError logs the soft and fatal legs, so
	// a second call printed every "Warnings:" block twice.
	attestorErr := classifyAttestorRunError(runErr)
	runFailed := storageErr != nil || attestorErr != nil ||
		(summary.WrappedCommand != nil && summary.WrappedCommand.ExitCode != 0)
	summary.ComputeStandardsAssessment(runFailed)
	// The ceiling and next steps: what this run's observed shape could support
	// at most, and what would raise it. Still not a level; see standards.Compute.
	slsaObs, alpsObs := runObservations(summary, results, runFailed, processEnv, func() []*x509.Certificate { return runPlatformAnchor(ro.PlatformURL) })
	summary.Standards = standards.ComputeSplit(slsaObs, alpsObs, standards.ScopeRun, runAudience(summary, attestors))
	summary.AssuranceLevel = ro.ResolvedAssuranceLevel()
	// Carry the capture delta (already warned about above) into the structured
	// summary so a CI job can consume it. nil when nothing declared an
	// expectation — an empty report would falsely read as "capture verified".
	summary.Capture = captureReport
	// Non-upload warning: when a platform is configured (--platform-url set)
	// and signing succeeded but Archivista upload was never enabled, the signed
	// attestation lives only on the operator's disk — it was NOT stored on the
	// platform, so nothing on the platform can verify against it later. That is
	// a silent surprise for a first-run operator who passed --platform-url
	// expecting end-to-end platform integration. Call it out with the one flag
	// that fixes it.
	//
	// Upload is auto-enabled whenever a platform identity is present, so this
	// fires only when there is no usable identity (e.g. a local-key run with no
	// `cilock login`) or upload was explicitly disabled — don't prescribe a flag
	// that may not be the fix.
	notUploaded := ""
	if shouldWarnNotUploaded(ro.PlatformURL, ro.ArchivistaOptions.Enable, runFailed, ro.OutputJSON()) {
		notUploaded = notUploadedHint(os.Getenv, ro.PlatformURL)
	}
	writeRunReport(os.Stderr, ro.SummaryMode, summary, runFailed, notUploaded)
	if ro.OutputJSON() {
		if err := summary.WriteJSON(os.Stdout); err != nil {
			// Don't mask a successful run on a summary-marshal error, but make
			// it loud — an agent relying on the JSON contract needs to know.
			fmt.Fprintf(os.Stderr, "error: failed to emit JSON run summary: %v\n", err)
		}
	}

	// Return the deferred attestor error (e.g. secretscan fail-on-detection)
	// after writing all output files. Soft attestor errors (sbom found no
	// SBOM file, etc.) are demoted to warnings and the process exits 0;
	// only contract violations (signer failure, tracing unsupported,
	// command exit, etc.) propagate to a non-zero exit (exit_codes.go). See finding #221.
	runErr = errors.Join(storageErr, attestorErr)
	// The wrapped command's own exit code is the process's (exit_codes.go): CI fails the step the way the build did.
	if runErr != nil && summary.WrappedCommand != nil && summary.WrappedCommand.ExitCode > 0 {
		return buildExitError{summary.WrappedCommand.ExitCode, runErr}
	}
	return runErr
}

// refusedPartialRun is the error of a run the workflow refused to sign because
// an attestor failed without recordable evidence. Nothing was written or
// uploaded. The process exits with the wrapped command's own code when it
// exited non-zero, as a written run does (exit_codes.go), and 70 otherwise.
func refusedPartialRun(partial *workflow.PartialRunError, attestors []attestation.Attestor) error {
	if wc := wrappedCommandOutcome(nil, attestors); wc != nil && wc.ExitCode > 0 {
		return buildExitError{wc.ExitCode, partial}
	}
	return partial
}

// writeRunReport prints the human run report in the --summary mode (#12581).
// It shapes only this report on stderr: the short line carries the
// not-uploaded remedy itself, and none stays silent unless the run failed.
// An unresolved mode (a caller that bypassed PreRunE) prints the full report.
func writeRunReport(w io.Writer, mode options.SummaryMode, summary *options.RunSummary, runFailed bool, notUploaded string) {
	switch mode {
	case options.SummaryShort:
		summary.WriteShort(w, runFailed, notUploaded)
		_, _ = io.WriteString(w, summary.TrustWarning())
	case options.SummaryNone:
		if runFailed {
			summary.WriteShort(w, runFailed, "")
		} else {
			_, _ = io.WriteString(w, summary.ShortSecretScanLine())
		}
	default:
		summary.WriteHuman(w)
		if notUploaded != "" {
			_, _ = fmt.Fprintln(w, "warning: signed locally; not uploaded to the platform. To store attestations there, "+notUploaded)
		}
		_, _ = io.WriteString(w, summary.TrustWarning())
	}
}

// inventoryCompanionKinds are the fileinventory kinds a compact run may write
// beside --outfile, as <outfile>-<kind>-inventory.json (persistRunResults).
var inventoryCompanionKinds = []string{"product", "material"}

// refuseTakenEvidencePaths is persistRunResults' "refuse existing or
// inaccessible evidence path" rule, applied at run START. Under the compact
// profile cilock never overwrites evidence, and every path it could refuse on
// (the outfile and its inventory companions) is known before the wrapped
// command runs; checking only after the command wasted the whole build and
// threw away a signed run (H6). The post-run check stays as the backstop for
// a path created while the command ran, and for exported-attestor companions
// whose names are only known after the run.
//
// A stale companion is refused even when this run may not write that
// companion: the refused path sits where this run's evidence set would go,
// and a mixed set is worse than a refusal naming the file to move.
func refuseTakenEvidencePaths(outFile string, compact bool) error {
	if outFile == "" || !compact {
		return nil
	}
	paths := []string{outFile}
	for _, kind := range inventoryCompanionKinds {
		paths = append(paths, outFile+"-"+kind+"-inventory.json")
	}
	paths = append(paths, outFile+traceCompanionSuffix)
	for _, path := range paths {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return fmt.Errorf("%w (checked before the command runs)", takenEvidencePathError(path, outFile))
		}
	}
	return nil
}

// maxOutfileSuggestions bounds the search for a free numbered outfile.
const maxOutfileSuggestions = 99

// takenEvidencePathError is the refusal for an evidence path that already
// exists or cannot be checked. It says which file of the evidence set is in
// the way (the outfile, or a companion the author never named), that every
// run needs a fresh outfile, and a concrete free one to pass.
func takenEvidencePathError(path, outFile string) error {
	role := "the --outfile itself"
	if path != outFile {
		kind := "a companion"
		if path == outFile+traceCompanionSuffix {
			kind = "the command-run trace companion"
		}
		for _, k := range inventoryCompanionKinds {
			if path == outFile+"-"+k+"-inventory.json" {
				kind = "the " + k + " inventory"
			}
		}
		role = fmt.Sprintf("%s written beside --outfile %q", kind, outFile)
	}
	msg := fmt.Sprintf("refuse existing or inaccessible evidence path %q (%s); select a new --outfile: "+
		"cilock never overwrites evidence, so every run, a re-run of the same step included, needs a fresh --outfile "+
		"whose companion files do not exist either", path, role)
	if next := suggestFreshOutfile(outFile); next != "" {
		msg += ". Next: rerun with --outfile " + shellQuote(next)
	} else {
		msg += ". Next: pass an --outfile that does not exist yet, in a directory you can read and write"
	}
	return errors.New(msg)
}

// suggestFreshOutfile returns the first <stem>-<n><ext> (n from 2) beside
// outFile whose outfile and inventory companions are all verifiably absent,
// or "" when none is, or when the name holds a character a terminal would
// act on (it is shown to be pasted).
func suggestFreshOutfile(outFile string) string {
	return suggestFreshOutfileWith(outFile, companionPaths)
}

// suggestFreshOutfileWith is suggestFreshOutfile over a caller's companion
// set: an exporting run also writes <outfile>-<attestor>.json.
func suggestFreshOutfileWith(outFile string, companions func(string) []string) string {
	for _, r := range outFile {
		if !unicode.IsPrint(r) {
			return ""
		}
	}
	ext := filepath.Ext(outFile)
	stem := strings.TrimSuffix(outFile, ext)
	for n := 2; n <= maxOutfileSuggestions+1; n++ {
		candidate := fmt.Sprintf("%s-%d%s", stem, n, ext)
		free := true
		for _, p := range append([]string{candidate}, companions(candidate)...) {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				free = false
				break
			}
		}
		if free {
			return candidate
		}
	}
	return ""
}

// traceCompanionSuffix names the command-run trace companion beside --outfile:
// persistRunResults files an exported or companion envelope as
// <outfile>-<attestor>-<companion>.json, here command-run and command-run-trace.
const traceCompanionSuffix = "-" + commandrun.Name + "-" + commandrun.TraceCompanionName + ".json"

func companionPaths(outFile string) []string {
	out := make([]string, 0, len(inventoryCompanionKinds)+1)
	for _, kind := range inventoryCompanionKinds {
		out = append(out, outFile+"-"+kind+"-inventory.json")
	}
	return append(out, outFile+traceCompanionSuffix)
}

func writeRunPreflight(o options.RunOptions, detectedNames []string, cmdErr error, preflightWarned bool) {
	fmt.Fprintln(os.Stderr, "cilock pre-flight:")
	fmt.Fprintf(os.Stderr, "  attestations (operator + detected): %v\n", o.Attestations)
	if len(detectedNames) > 0 {
		fmt.Fprintf(os.Stderr, "  workload auto-added: %v\n", detectedNames)
	}
	fmt.Fprintf(os.Stderr, "  hardening: %s\n", o.Hardening)
	fmt.Fprintf(os.Stderr, "  capture-mode: %s\n", o.CaptureMode)
	if cmdErr != nil {
		fmt.Fprintf(os.Stderr, "  WARN: %v\n", cmdErr)
	}
	if preflightWarned {
		fmt.Fprintln(os.Stderr, "  (see WARN lines above — at least one attestor's prerequisite is missing)")
	}
	fmt.Fprintln(os.Stderr, "  (--validate-only — exiting without running the command)")
}

// persistRunResults preserves workflow-signed bytes. Modern inventories are
// identified by predicate type, saved before any upload, and uploaded only by
// flag or compiled-profile consent. The parent is never persisted ahead of its
// inventories.
func persistRunResults(ctx context.Context, ro *options.RunOptions, results []workflow.RunResult, summary *options.RunSummary, compact bool) error { //nolint:gocognit,gocyclo,funlen
	summary.OutFile = ""
	statements := make([]intoto.Statement, len(results))
	inventories := make(map[int]int) // result index -> unsigned summary entry
	var exported []string
	for i, result := range results {
		if err := json.Unmarshal(result.SignedEnvelope.Payload, &statements[i]); err != nil {
			return fmt.Errorf("decode signed run statement: %w", err)
		}
		if statements[i].PredicateType != fileinventory.Type {
			if result.AttestorName != "" {
				exported = append(exported, result.AttestorName)
			}
			continue
		}
		var payload struct {
			Kind string `json:"kind"`
		}
		if err := json.Unmarshal(statements[i].Predicate, &payload); err != nil {
			return fmt.Errorf("decode signed inventory: %w", err)
		}
		entries, err := fileinventory.Decode(statements[i].Predicate, payload.Kind)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(statements[i].Predicate)
		digest := hex.EncodeToString(sum[:])
		found := false
		for j, inv := range summary.Inventories {
			if inv.State == fileinventory.StateDetached && inv.Kind == payload.Kind && inv.Digest == digest && inv.Bytes == len(statements[i].Predicate) && inv.FileCount == len(entries) {
				for _, previous := range inventories {
					if previous == j {
						return fmt.Errorf("ambiguous duplicate %s inventory", inv.Kind)
					}
				}
				inventories[i], found = j, true
				break
			}
		}
		if !found {
			return fmt.Errorf("signed %s inventory has no matching parent reference", payload.Kind)
		}
	}
	for j, inv := range summary.Inventories {
		if inv.State != fileinventory.StateDetached {
			continue
		}
		found := false
		for _, index := range inventories {
			found = found || index == j
		}
		if !found {
			return fmt.Errorf("missing signed %s inventory companion", inv.Kind)
		}
	}
	if ro.OutFilePath == "" && len(inventories) == 0 && len(exported) > 0 {
		return exportNeedsOutfileError(ro.StepName, exported)
	}
	// With no --outfile the collection still goes to stdout, as it always has, so
	// pipes and CI steps keep working when a run produces companions. The
	// companions (and a private copy of the collection beside them) go to the
	// evidence directory, whose location and digests the run summary prints.
	collectionToStdout := ro.OutFilePath == "" && len(inventories) > 0
	if ro.OutFilePath == "" && len(inventories) > 0 {
		runDir, err := newRunEvidenceDir()
		if err != nil {
			return err
		}
		ro.OutFilePath = filepath.Join(runDir, "attestation.json")
		if ro.SummaryMode != options.SummaryShort && ro.SummaryMode != options.SummaryNone {
			fmt.Fprintf(os.Stderr, "cilock evidence directory: %q\n", runDir)
		}
	}

	paths := make([]string, len(results))
	seenPaths := make(map[string]bool)
	for i, result := range results {
		path := ro.OutFilePath
		if j, modern := inventories[i]; modern {
			path += "-" + summary.Inventories[j].Kind + "-inventory.json"
		} else if result.AttestorName != "" {
			name := strings.ReplaceAll(result.AttestorName, "/", "-")
			if strings.ContainsAny(name, "\\\x00\r\n") || name == "." || name == ".." {
				return fmt.Errorf("ambiguous exported attestor name %q", result.AttestorName)
			}
			path += "-" + name + ".json"
		}
		paths[i] = path
		if path == "" {
			continue
		}
		key, err := filepath.Abs(path)
		if err != nil {
			return err
		}
		key = strings.ToLower(key) // refuse aliases even on case-insensitive filesystems
		if seenPaths[key] {
			return fmt.Errorf("ambiguous run output path %q", path)
		}
		seenPaths[key] = true
		if compact || len(inventories) > 0 {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				return takenEvidencePathError(path, ro.OutFilePath)
			}
		}
	}
	// Retain ALL modern inventories first. Upload failure must not strand a
	// second, already-signed inventory that had not reached its turn in the loop.
	for i, result := range results {
		j, modern := inventories[i]
		if !modern {
			continue
		}
		body, err := json.Marshal(result.SignedEnvelope)
		if err != nil {
			return err
		}
		if err := writePrivateRunEnvelope(paths[i], body); err != nil {
			return fmt.Errorf("save %s inventory: %w", summary.Inventories[j].Kind, err)
		}
		summary.Inventories[j].Path = paths[i]
	}
	// Workflow emits companions before the parent. Keep that ordering for
	// legacy exporters, but explicitly move modern companions ahead of parents.
	order := make([]int, 0, len(results))
	for i := range results {
		if _, modern := inventories[i]; modern {
			order = append(order, i)
		}
	}
	for i := range results {
		if _, modern := inventories[i]; !modern {
			order = append(order, i)
		}
	}
	for _, i := range order {
		result := results[i]
		j, modern := inventories[i]
		if !modern {
			if err := saveRunEnvelope(result.SignedEnvelope, paths[i], compact || len(inventories) > 0, ro.OutputJSON()); err != nil {
				return err
			}
			if err := recordCollection(summary, statements[i].PredicateType, paths[i], collectionToStdout, result.SignedEnvelope, ro.OutputJSON()); err != nil {
				return err
			}
		}
		if !ro.ArchivistaOptions.Enable || (modern && !ro.UploadInventories) {
			continue
		}
		client, err := ro.ArchivistaOptions.Client()
		if err != nil {
			return retainedEvidenceError(fmt.Errorf("create archivista client: %w", err),
				retainUnstoredEnvelope(paths[i], result.SignedEnvelope), ro.ArchivistaOptions.Url)
		}
		ref := evidenceRef{
			Step:     summary.Step,
			Subjects: lostSubjectNames(summary.Subjects),
			Outfile:  paths[i],
		}
		// Ask whether the tenant trusts the signer for the collection only:
		// every envelope of one run carries the same signer (#25156).
		collection := !modern && attestation.IsCollectionType(statements[i].PredicateType)
		var trust *archivista.UploadTrust
		if collection {
			ref.trust = &trust
		}
		gitoid, err := storeEvidence(ctx, client, result.SignedEnvelope, ref)
		if err != nil {
			return retainedEvidenceError(uploadError(ro.PlatformURL, err),
				retainUnstoredEnvelope(paths[i], result.SignedEnvelope), ro.ArchivistaOptions.Url)
		}
		log.Infof("Stored in archivista as %q", gitoid)
		if modern {
			summary.Inventories[j].Uploaded, summary.Inventories[j].Gitoid = true, gitoid
		} else if collection {
			summary.Uploaded, summary.Gitoid = true, gitoid
			summary.Trust = uploadTrustReport(trust, result.SignedEnvelope, ro.PlatformURL)
			for j := range summary.Inventories {
				if summary.Inventories[j].State == "inline" {
					summary.Inventories[j].Uploaded, summary.Inventories[j].Gitoid = true, gitoid
				}
			}
		}
	}
	return nil
}

func newRunEvidenceDir() (string, error) {
	store, err := auth.StorePath() // Resolves location only; never reads a credential.
	if err != nil {
		return "", fmt.Errorf("resolve inventory evidence directory: %w", err)
	}
	dir := filepath.Join(filepath.Dir(store), "evidence")
	runDir, err := newPrivateRunDir(dir)
	if err != nil {
		return "", fmt.Errorf("create run evidence directory: %w", err)
	}
	return runDir, nil
}

// recordCollection notes where a saved collection went. With no --outfile and
// companions it also writes the collection to stdout, where such a run has
// always put it, after its private copy and companions are on disk.
func recordCollection(summary *options.RunSummary, predicateType, path string, toStdout bool, envelope dsse.Envelope, jsonOutput bool) error {
	if !attestation.IsCollectionType(predicateType) {
		return nil
	}
	summary.OutFile = path
	if !toStdout {
		return nil
	}
	return saveRunEnvelope(envelope, "", false, jsonOutput)
}

func saveRunEnvelope(envelope dsse.Envelope, path string, private, jsonOutput bool) error {
	body, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	if path != "" && private {
		if err := writePrivateRunEnvelope(path, body); err != nil {
			if errors.Is(err, syscall.ENOSPC) {
				return withExit(exitIOErr, fmt.Errorf("save run envelope: %w", err))
			}
			return withExit(exitCantCreat, fmt.Errorf("save run envelope: %w\n  check that the directory of --outfile exists and this user can write it", err))
		}
		return nil
	}
	out, err := loadOutfile(path)
	if err != nil {
		return err
	}
	if jsonOutput && path == "" {
		out = os.Stderr
	}
	_, err = out.Write(body)
	if out != os.Stderr {
		closeOutfile(out)
	}
	if err != nil {
		return fmt.Errorf("write run envelope: %w", err)
	}
	return nil
}

// shouldWarnNotUploaded reports whether the run should emit the "signed locally;
// not uploaded" stderr warning. The condition: a platform was configured
// (platformURL non-empty) but Archivista upload was never enabled, the run did
// not fatally fail (so there IS a completed signed attestation that could have
// been uploaded), and the operator is not consuming machine-readable JSON (where
// the Uploaded:false field already carries this fact). Pure so the policy is
// unit-testable without driving a full run.
func shouldWarnNotUploaded(platformURL string, archivistaEnabled, runFailed, jsonOutput bool) bool {
	return platformURL != "" && !archivistaEnabled && !runFailed && !jsonOutput
}

// uploadError wraps an Archivista store failure.
//
// Two distinct failure classes reach here, and they need different advice.
//
// A 401/403 means signing succeeded and the server refused the credential. It
// does not say why, so the message lists the possibilities and the one-time
// fix (`cilock trust`) without asserting any. This is decided on the TYPED status code, not by
// running strings.Contains over the message: the error carries up to 500 bytes
// of server response body, so a 503 whose body happened to mention 401 used to
// be mis-advised as an auth problem.
//
// Anything else has already been through the bounded retry in the Archivista
// client (see archivista.WithRetry), so by the time it lands here a transient
// 5xx has been retried and is still failing. The signed envelope cannot be
// stored out of band — an attestation is evidence of an execution, and
// uploading a held bundle later would detach the evidence from the act that
// produced it — so the recovery genuinely is to re-run `cilock run`. Say that
// plainly rather than leaving the operator hunting for an upload command that
// does not, and should not, exist.
// notUploadedHint says how to get this run's evidence stored: in CI, trust
// the job's own identity once (no secret in the job); elsewhere, log in.
func notUploadedHint(getenv func(string) string, platformURL string) string {
	if auth.CIProviderFromEnv(getenv) == auth.CINone {
		return options.CILoginHint(getenv, platformURL)
	}
	return options.CITrustHint(getenv, platformURL)
}

func uploadError(platformURL string, err error) error {
	var statusErr *archivista.StatusError
	isAuth := errors.As(err, &statusErr) &&
		(statusErr.StatusCode == http.StatusUnauthorized || statusErr.StatusCode == http.StatusForbidden)
	if platformURL != "" && isAuth {
		// Say what the SERVER said and what is unproven. A 401/403 is a refusal of
		// the presented credential; this function never learns whether the
		// identity is untrusted, unenrolled, or holding a token that expired or
		// was minted for another audience, so it must not name one (#9358).
		return withExit(exitNoPerm, fmt.Errorf("upload to %s rejected (%w)\n"+
			"  the server refused the credential presented for this upload; the attestation was signed but not stored.\n"+
			"  This can mean an expired or wrong-audience token, a revoked or unenrolled identity, or a repo the platform has not been told to trust.\n"+
			"  If this identity has never uploaded here: %s\n"+
			"  or sign without uploading via --enable-archivista=false",
			platformURL, err, options.CITrustHint(os.Getenv, platformURL)))
	}
	code := exitUnavailable
	if isAuth {
		code = exitNoPerm
	}
	// Deliberately does not claim "after retrying": a terminal status (400, 404,
	// 422) never entered the retry loop, and retry can be switched off. The
	// wrapped error already reports "gave up after N attempts" when retries
	// actually ran, so asserting it here would be wrong in exactly the cases
	// where an operator most needs the message to be accurate.
	return withExit(code, fmt.Errorf("failed to store attestation on the platform: %w\n"+
		"  the attestation was signed but not stored, so this run produced no platform evidence — re-run `cilock run` to regenerate it\n"+
		"  if every attempt timed out, raise the per-attempt deadline with --archivista-upload-timeout (more retries cannot lengthen one attempt);\n"+
		"  tune the retry with --archivista-upload-retries / --archivista-upload-retry-budget, or run with --log-level debug for per-attempt detail",
		err))
}

// buildRunSummary assembles the structured RunSummary from data the run
// already produced: the signed collection's subjects (the correlation
// anchors), the attestor set with each one's ran/skipped/failed status, the
// signer kind, the wrapped command's exit code, and the platform/credential
// facts captured during ResolvePlatformDefaults. Pure given its inputs so the
// assembly logic is unit-testable without a live run.
func buildRunSummary(
	ro options.RunOptions,
	args []string,
	attestors []attestation.Attestor,
	results []workflow.RunResult,
	signerProviders map[string]struct{},
	uploadedGitoid string,
	runErr error,
) *options.RunSummary {
	s := &options.RunSummary{
		Step:               ro.StepName,
		WorkingDir:         ro.WorkingDir,
		PlatformURL:        ro.PlatformURL,
		Tenant:             ro.ResolvedTenantName(),
		Signer:             signerKind(signerProviders),
		SignerEmail:        ro.ResolvedSignerEmail(),
		TimestampAuthority: ro.TimestampServers,
		FulcioURL:          ro.ResolvedFulcioURL(),
		ArchivistaURL:      ro.ArchivistaOptions.Url,
		Uploaded:           uploadedGitoid != "",
		Gitoid:             uploadedGitoid,
		OutFile:            ro.OutFilePath,
		Subjects:           collectionSubjects(results),
		Attestors:          attestorOutcomes(attestors, runErr),
	}
	// An agent run names the SPIFFE principal the platform issued and drops the
	// human email outright. The drop is belt-and-braces — the agent path never
	// populates the email — and it is what makes "the summary cannot name a
	// human for an agent signature" a property of this function rather than of
	// every future edit to the resolution path.
	if principal := ro.ResolvedAgentPrincipal(); principal != "" {
		s.AgentPrincipal = principal
		s.PrincipalKind = options.PrincipalKindAgent
		s.SignerEmail = ""
	}
	// Only report a platform-derived Fulcio/TSA/Archivista when the platform
	// is actually in play. Offline runs (--platform-url "" / --offline) leave
	// them blank — otherwise the summary contradicts itself by naming the
	// hosted Archivista the run deliberately opted out of.
	if ro.PlatformURL == "" {
		s.FulcioURL = ""
		s.TimestampAuthority = nil
		// Keep an Archivista URL only when an upload actually happened (the
		// operator pointed --archivista-server at their own store and enabled
		// it); otherwise drop the misleading hosted default.
		if !ro.ArchivistaOptions.Enable {
			s.ArchivistaURL = ""
		}
	}
	if cmd := wrappedCommandOutcome(args, attestors); cmd != nil {
		s.WrappedCommand = cmd
	}
	// Record the in-process anti-tamper state that was in effect while the
	// signing key was live (read back from the kernel by keyguard.Protect in
	// preRoot, never asserted). This is a scoped runtime observation, not by
	// itself proof of SLSA or ALPS conformance.
	if kp := keyguard.Current(); kp.Applied {
		s.KeyProtection = &kp
	}
	// Signing-path and network observations are carried independently. Neither
	// is promoted into a SLSA Build or ALPS level by this producer-side summary.
	//
	// Require BOTH that cilock installed a workflow OIDC token AND that the
	// fulcio signer was the one actually used: the workflow flag alone could be
	// stale if an explicit signer override won at sign time, so we confirm the
	// signer kind before reporting the workflow-identity path.
	s.WorkflowIdentity = ro.SignerIsWorkflowIdentity() && s.Signer == signerProviderFulcio
	s.Inventories = runInventorySummaries(results)
	stampNetworkObservation(s, attestors)
	stampSecretScan(s, attestors)
	// This host's own addresses are shown only when the operator asked for
	// the full summary by name (#13622).
	s.ShowHostAddresses = ro.SummaryMode == options.SummaryFull && ro.SummaryRequested
	s.ExplainStandards = ro.Explain
	return s
}

func runInventorySummaries(results []workflow.RunResult) []options.RunInventory {
	var inventories []options.RunInventory
	for _, result := range results {
		for _, captured := range result.Collection.Attestations {
			inv := options.RunInventory{State: "inline"}
			var ref *fileinventory.Reference
			switch a := captured.Attestation.(type) {
			case *material.Attestor:
				if a.InventoryReference() == nil && a.ManifestUploaded != nil && *a.ManifestUploaded {
					continue // Legacy manifests keep their existing storage behavior.
				}
				inv.Kind, inv.FileCount = string(attestation.MaterialRunType), len(a.Leaves())
				ref = a.InventoryReference()
			case *product.Attestor:
				inv.Kind, inv.FileCount = string(attestation.ProductRunType), len(a.Leaves())
				ref = a.InventoryReference()
			default:
				continue
			}
			if ref != nil {
				inv.State, inv.Digest, inv.Bytes, inv.FileCount = ref.State, ref.Digest, ref.Bytes, ref.FileCount
			} else if inv.FileCount == 0 {
				inv.State = "empty"
			}
			inventories = append(inventories, inv)
		}
	}
	return inventories
}

// stampNetworkObservation records the wrapped command's observed network
// behavior. It is meaningful ONLY when tracing actually captured. It never
// labels the build hermetic: network is only one part of that assessment.
//
// This observation conservatively counts channels that can fetch external
// inputs. Ordinary local IPC and bind/listen operations are excluded.
// stampSecretScan copies the secretscan attestor's findings into the summary:
// rule, location and line, never the matched text (#14622).
func stampSecretScan(s *options.RunSummary, attestors []attestation.Attestor) {
	for _, a := range attestors {
		ss, ok := a.(*secretscan.Attestor)
		if !ok || len(ss.Findings) == 0 {
			continue
		}
		r := &options.SecretScanReport{}
		for _, f := range ss.Findings {
			// The summary is this process's output, like the attestor's own
			// log, so it names the file; the predicate carries only the
			// location (#25595).
			at := f.Source()
			if at == "" {
				at = f.Location
			}
			r.Findings = append(r.Findings, options.SecretScanFinding{RuleID: f.RuleID, Location: at, Line: f.Line})
		}
		s.SecretScan = r
	}
}

func stampNetworkObservation(s *options.RunSummary, attestors []attestation.Attestor) {
	for _, a := range attestors {
		cr, ok := a.(*commandrun.CommandRun)
		if !ok || !cr.TracingEnabled() {
			continue
		}
		mode := traceModeLabel(cr)
		if mode == "" {
			// Tracing was requested but captured nothing (unsupported platform or a
			// failed backend) — no evidence, so make no network claim.
			return
		}
		s.Tracing = mode
		if mode == "ptrace" {
			s.TracerReason = cr.TraceBackendReason()
		}
		if cr.Summary != nil && cr.Summary.Coverage != nil {
			cov := cr.Summary.Coverage
			tc := &options.TraceCoverageSummary{Tracer: cov.Tracer, Complete: cov.Complete}
			for _, g := range cov.Gaps {
				tc.Gaps = append(tc.Gaps, g.Kind)
			}
			s.TraceCoverage = tc
		}
		s.NetworkEgress = externalEgress(cr.Processes)
		// AN EMPTY EGRESS LIST MEANS NOTHING UNLESS THE CHANNEL THAT WOULD
		// HAVE REPORTED EGRESS IS KNOWN TO WORK. The check above already
		// refuses a trace that captured NOTHING; the macOS backend adds a
		// case it does not reach — the trace succeeds, has a capture mode,
		// records execs and files, and its NETWORK reports specifically were
		// never proven to arrive. Without this, a backend that accepted the
		// sandbox profile and then emitted no network reports at all handed
		// back an empty list for a build that could have fetched anything,
		// and it was stamped as an observation of no egress.
		//
		// Any egress that DID arrive stays in the list either way: a report
		// that came back is evidence regardless of whether the channel was
		// proven complete. It is only the NEGATIVE claim that needs the
		// capability, because only the negative claim rests on absence.
		// An empty egress list means nothing unless the channel that would have
		// reported egress is known to work. The check above already refuses a
		// trace that captured NOTHING; the darwin backend adds a case it does
		// not reach — the trace succeeds, has a capture mode, records execs and
		// files, and only its NETWORK reports were never proven to arrive.
		s.NoExternalNetworkEgressObserved = len(s.NetworkEgress) == 0 && networkChannelProven(cr)
		// Surfaced, not refused. These execs were observed but could not be
		// tied to the tree, and they carry no image identity in the
		// attestation by design — so an image policy cannot match them and a
		// forbidden fast child would otherwise read as a bare pid gap that
		// nothing an operator looks at mentions.
		if d := cr.Summary.Diagnostics.Darwin; d != nil {
			s.UnattributedExecs = len(d.UnprovenExecs)
			// Rejected records, so nothing of the build's is missing — but
			// something was writing kernel-shaped messages into the log while
			// it ran, and a counter nobody reads does not tell an operator.
			s.ForgedReportRecords = d.ForgedRecords
		}
		return
	}
}

// networkChannelProven reports whether the backend established that its
// network reports actually arrive, rather than assuming it from the capture
// request it made.
//
// The darwin sandbox-report backend proves its report channel with a live
// probe and records the result. A Linux backend must say, in the signed
// coverage.network, that it records every network path and lost no event: the
// eBPF backend missed UDP, IPv6 UDP, raw and packet sends until #14831, ptrace
// still misses sendmsg and sendmmsg (#14848), and neither sees accept,
// receive, or a connect through io_uring. Absent or incomplete coverage is
// unknown, never "none" (docs/design/planned/trace-network-coverage.md).
func networkChannelProven(cr *commandrun.CommandRun) bool {
	if cr.Summary == nil {
		return false
	}
	if d := cr.Summary.Diagnostics.Darwin; d != nil {
		return d.NetworkObserved
	}
	return cr.Summary.Coverage != nil && cr.Summary.Coverage.Network.Credited()
}

// traceModeLabel returns the commandrun capture mode that actually observed the
// build ("ebpf", "ptrace", or the raw mode string), or "" when the attestor
// recorded NO capture. The empty return prevents an unsupported or failed trace
// from being rendered as an observation of no egress.
func traceModeLabel(cr *commandrun.CommandRun) string {
	if cr.Summary == nil {
		return ""
	}
	switch {
	case strings.Contains(cr.Summary.CaptureMode, "ebpf"):
		return "ebpf"
	case strings.Contains(cr.Summary.CaptureMode, "ptrace"):
		return "ptrace"
	default:
		return cr.Summary.CaptureMode // raw mode, or "" when none was recorded
	}
}

// externalEgress returns the sorted, de-duplicated set of network destinations
// the traced processes connected to. See egressEndpoint for classification.
func externalEgress(procs []commandrun.ProcessInfo) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, p := range procs {
		if p.Network == nil {
			continue
		}
		for _, c := range p.Network.Connections {
			ep, ok := egressEndpoint(c)
			if !ok {
				continue
			}
			if _, dup := seen[ep]; dup {
				continue
			}
			seen[ep] = struct{}{}
			out = append(out, ep)
		}
	}
	sort.Strings(out)
	return out
}

// egressEndpoint classifies one observed connect() as a channel through which
// a command can pull an external input, returning a named endpoint and true:
//
//   - External IP egress — an IP-family connect() to a non-loopback host.
//   - Loopback IP — a connect() to 127.0.0.0/8 or ::1 reaches a localhost
//     service or proxy, which can itself fetch external inputs. We cannot prove
//     it didn't, so it is counted (labelled "loopback:<host>:<port>").
//   - Container-runtime UNIX sockets — an AF_UNIX connect() to docker.sock /
//     containerd / podman / crio can pull images or run commands that fetch
//     undeclared inputs (labelled "unix:<path>").
//   - Remote-capable non-IP families — AF_VSOCK reaches the hypervisor host
//     from a guest, so a build can pull an undeclared input over one exactly as
//     it can over TCP (labelled "<family>:<host>:<port>").
//   - Any family the vocabulary does NOT classify — see THE DEFAULT IS TO
//     COUNT below (labelled "unclassified-family:<family>:<host>:<port>").
//   - An operation the observer SAW and could not describe, which the
//     vocabulary names FamilyNotObservable (labelled
//     "unclassified-family:(family-not-observable):<host>:<port>"). An
//     unwatched channel is one a build could have fetched through, and no
//     amount of not looking turns that into proof it did not.
//
// Ordinary AF_UNIX IPC (D-Bus, NSS, journald, …) and bind()/listen() are NOT
// counted: they are pervasive in any build and are not input-fetch vectors.
//
// WHICH FAMILIES REACH WHAT IS NOT DECIDED HERE. commandrun owns that
// vocabulary and classifies it in one table (commandrun.ClassifySocketFamily),
// because this filter is the place where an unrecognised family turns into a
// false observation: a family this function fails to count drops out of
// externalEgress and publishes "no external egress observed" for a command that
// used an unclassified channel. Asking the vocabulary
// means a family the attestor learns to emit — an IP socket whose version a
// backend could not read, say — is counted here without this file being edited.
//
// THE DEFAULT IS TO COUNT, NOT TO SKIP, and that is the difference between a
// classifier that is total over its COMPILE-TIME constants and one that is
// total over its RUNTIME input. commandrun's constants are all classified and a
// gate proves it — but the Linux tracer writes "AF_<n>" for any domain it has
// no name for, and no constant declares "AF_42". Such a string reached this
// switch, matched nothing, and was dropped. AF_VSOCK is the case that makes it
// a hole rather than a nuisance: it is remote-capable, so a command could talk
// to its host over one while the summary reported an empty egress list.
//
// So an unclassified family COUNTS as egress, labelled
// "unclassified-family:<family>:…" so the reason is legible in the signed
// summary rather than silent. Counting (rather than erroring) is deliberate:
// this is an attestation, and the honest report of "a channel I cannot vouch
// for was used" is an observation a verifier can read and a policy can waive —
// not a failed build on a kernel we have never seen. The cost is
// bounded because the tracer names every domain the vocabulary knows
// (AF_NETLINK, on every Linux build, included), so ordinary builds never reach
// this default.
// isInboundSyscall reports whether an operation ACCEPTED an inbound
// connection, under any of the names a backend might use for it.
//
// The kernel has more than one accept entry point and backends differ: Linux
// commonly reports accept4 where the darwin sandbox channel reports a plain
// inbound accept. Matching one spelling would let the other fall through as
// "not connect" and be dropped — an inbound input channel silently producing a
// no-egress summary — which is a spelling bug with the consequence of a
// security hole.
func isInboundSyscall(name string) bool {
	switch name {
	case "accept", "accept4":
		return true
	}
	return false
}

// isServingSyscall reports the operations that are the build OFFERING a
// service rather than reaching for input. These are the only operations
// dropped by name; everything unrecognised is counted instead.
func isServingSyscall(name string) bool {
	switch name {
	case "bind", "listen":
		return true
	}
	return false
}

func egressEndpoint(c commandrun.NetworkConnection) (string, bool) {
	// An ACCEPTED inbound connection is an undeclared input channel. The peer
	// was already running — its own outbound report is a stranger's and is
	// dropped — so if the build's inbound is ignored too, a helper outside
	// the tree can feed the build and the run still reads hermetic. The peer
	// is not observable from this channel, so the operation itself is the
	// evidence; it is labelled "inbound:" rather than a destination, the way
	// the resolver channel is labelled, so a policy that accepts a build
	// serving its own tests can waive precisely this and nothing else.
	if isInboundSyscall(c.Syscall) {
		// The PORT is part of the channel's identity. macOS often cannot
		// observe the peer host but does report the port, and collapsing
		// every accept onto "inbound:(host-not-observable)" meant a waiver
		// written for one intended test listener waived every inbound
		// channel on the machine.
		// THE FAMILY IS PART OF THE IDENTITY. Without it an AF_UNIX accept on
		// a socket someone created at the path "127.0.0.1:8080" is
		// indistinguishable from an AF_INET accept on 127.0.0.1:8080, and
		// these labels are waivers.
		// The family AS REPORTED, not its class: the class collapses AF_INET
		// and AF_INET6 together, and the whole point here is that two channels
		// must not share a label. An unobservable family gets a name that
		// cannot be mistaken for one.
		fam := c.Family
		if fam == "" {
			fam = commandrun.FamilyNotObservable
		}
		if c.Port != 0 {
			return "inbound:" + fam + ":" + joinHostPort(c.Address, c.Port), true
		}
		return "inbound:" + fam + ":" + c.Address, true
	}
	// EVERY OPERATION IS ACCOUNTED FOR, and an unrecognised one is COUNTED.
	//
	// bind and listen really are serving rather than fetching, so they are
	// dropped by name. But dropping everything that is merely not "connect"
	// was a fail-open of the same shape this file already rejects for socket
	// FAMILIES: an op the decoder did not have a case for vanished, and a
	// vanished operation reads downstream as "there was nothing there". The
	// linux backend's opName already returns "unknown" for an op it cannot
	// name, and a future backend will add operations before this consumer
	// learns about them.
	//
	// So: known-serving is dropped, known-fetching is classified, and anything
	// else is counted under a label that says plainly it was not understood.
	if isServingSyscall(c.Syscall) {
		return "", false
	}
	if c.Syscall != "connect" {
		return labelledEndpoint("unclassified-syscall:"+c.Syscall, c), true
	}

	switch commandrun.ClassifySocketFamily(c.Family) {
	case commandrun.FamilyClassUnix:
		// AF_UNIX: container-runtime control sockets and the system resolver
		// are fetch vectors; ordinary local IPC is not.
		if isContainerRuntimeSocket(c.Address) {
			return "unix:" + c.Address, true
		}
		// NO PATH-BASED LABEL, and that includes the resolver. Labelling
		// mDNSResponder "resolver:" made the label a WAIVER a policy could
		// accept, resting on the pathname alone — and this channel cannot
		// authenticate a peer, so a privileged build or a prearranged helper
		// replacing that path inherits the waiver. Resolution really is
		// remote I/O by proxy and really should count; it counts as ordinary
		// unix egress, named by its path, and a policy that wants to accept
		// DNS waives that exact path knowing it is trusting a name.

		// A UNIX socket is a channel like any other. The OS's own IPC
		// endpoints (/var/run, systemd's, the system D-Bus, /dev/log) are
		// how a process talks to the system and do not count — counting them
		// would put hermeticity out of reach on every machine. Anything ELSE
		// — a socket under /tmp, under $HOME, in the workspace — is a peer
		// somebody set up, and a build can fetch undeclared inputs through a
		// local proxy at such a path exactly as it could over TCP. Those
		// count, labelled unix:<path>. A socket the tree itself bound counts
		// TOO: the report channel carries no unlink and no socket identity,
		// so "the tree bound this path earlier" cannot prove the listener
		// the connect reached was still the tree's — a stranger can rebind
		// an unlinked path between the two. A build that talks to its own
		// local server over a UNIX socket is therefore not hermetic under
		// this rule, and the endpoint says exactly which socket.
		// NO PATH IS EXEMPT. This channel reports a pathname and nothing
		// about the peer — no pid, no uid, no socket identity — so "this
		// path is the OS's own logging socket" is a claim about a NAME, not
		// about who answered. A privileged build, or a helper arranged
		// before the build ran, can replace /dev/log or /var/run/syslog and
		// the connection is then a bidirectional channel wearing a trusted
		// label. Three rounds of narrowing this allowlist (dropping the bind
		// exemption, then directory prefixes, then nscd) each ended with
		// another way to abuse a name; the honest end of that sequence is
		// that a name cannot carry the exemption at all. Every AF_UNIX
		// connect counts, and the endpoint says which socket, so a policy
		// that accepts a build talking to syslog waives exactly that path
		// and nothing else.
		return "unix:" + c.Address, true

	case commandrun.FamilyClassNonRemote:
		// Classified, DESCRIBED, and unable to name a remote host — AF_NETLINK
		// reaches the local kernel, AF_UNSPEC on connect() dissolves a UDP
		// socket's association and reaches nothing at all. The ONLY class that
		// is skipped on the strength of the family alone, and it is skipped
		// because the observer SAW what the operation was.
		return "", false

	case commandrun.FamilyClassUnobservable:
		// The observer saw an outbound operation and could not describe it.
		// That is not the same fact as the case above and it does not get the
		// same answer: an unwatched channel is one a build could have fetched
		// through, so it counts, labelled with WHY rather than with a family.
		return labelledEndpoint(unclassifiedFamilyLabel(c.Family), c), true

	case commandrun.FamilyClassIP:
		return ipEgressEndpoint(c)

	case commandrun.FamilyClassRemoteNonIP:
		return labelledEndpoint(c.Family, c), true

	default:
		// FamilyClassUndefined, and any class added to the vocabulary that this
		// switch has not learned yet. Both mean "this consumer cannot say what
		// the channel reaches", and the conservative reading of that is egress.
		return labelledEndpoint(unclassifiedFamilyLabel(c.Family), c), true
	}
}

// unclassifiedFamilyLabel names the channel in an egress entry for a family
// this consumer cannot vouch for, so a reader of the signed summary sees why
// it was counted instead of an unexplained endpoint. The entry has to say
// "something was reached and nothing about it could be named", which is a
// different statement from "nothing was reached".
//
// Two inputs mean the family was never read: the empty string an observer
// leaves when it records no family, and commandrun.FamilyNotObservable, the
// name a backend reports the same fact under. Both get the one label, because
// they are one fact.
func unclassifiedFamilyLabel(family string) string {
	if family == "" || family == commandrun.FamilyNotObservable {
		return "unclassified-family:(family-not-observable)"
	}
	return "unclassified-family:" + family
}

// labelledEndpoint joins a channel label to the destination as far as the
// observer could see it, so one egress entry names both WHAT channel the build
// used and WHERE it went. An unnameable destination becomes
// commandrun.HostNotObservable rather than disappearing.
// joinHostPort renders a host and port so the two cannot run together.
//
// An endpoint label is a POLICY WAIVER, so two different channels must never
// produce the same string. The ambiguity is specifically a field FOLLOWED BY
// another field: an IPv6 address contains ':', so "fd00::1" with port 443 and
// the bare address "fd00::1:443" both render as "fd00::1:443" when joined
// naively, and a waiver for one covers the other. net.JoinHostPort brackets a
// host containing ':' — the same rule URLs use — which keeps a legitimate
// IPv6 address readable instead of escaping it into noise.
//
// A field that ENDS the label (a unix path, an address with no port) needs
// nothing: it is the remainder, so there is nothing for it to run into.
func joinHostPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func labelledEndpoint(label string, c commandrun.NetworkConnection) string {
	where := c.Address
	if c.Hostname != "" {
		where = c.Hostname
	}
	if where == "" {
		where = commandrun.HostNotObservable
	}
	if c.Port != 0 {
		return label + ":" + joinHostPort(where, c.Port)
	}
	return label + ":" + where
}

// ipEgressEndpoint names an IP-family connect(). Loopback is called out
// because it reaches a localhost service or proxy that can itself fetch
// external inputs, which is a different fact for an operator than a direct
// external fetch — but both are external-input channels for this observation.
func ipEgressEndpoint(c commandrun.NetworkConnection) (string, bool) {
	host := c.Address
	if c.Hostname != "" {
		host = c.Hostname // prefer the TLS SNI hostname when known
	}
	if host == "" {
		// An IP connect() the observer could not name a destination for. It is
		// still an OBSERVED IP connect(), so it counts: "we could not look" must
		// never be published as "there was nothing there". HostNotObservable
		// exists precisely so this has a name that cannot be misread as a host.
		host = commandrun.HostNotObservable
	}
	// Escaped for the same reason as every other label field: a hostname or an
	// IPv6 address contains ':' and would otherwise run into the port, letting
	// two different destinations render as one waiver.
	endpoint := host
	if c.Port != 0 {
		endpoint = joinHostPort(host, c.Port)
	}
	// Loopback reaches a localhost service/proxy that can fetch external inputs;
	// label it so the observation identifies the indirect external-input path.
	if isLoopbackAddr(c.Address) {
		return "loopback:" + endpoint, true
	}
	return endpoint, true
}

// isLoopbackAddr reports whether an address is an IP loopback address.
func isLoopbackAddr(addr string) bool {
	if ip := net.ParseIP(addr); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// isContainerRuntimeSocket reports whether a UNIX socket path is a container
// runtime control socket (docker / containerd / podman / cri-o). Connecting to
// one during a build can pull images or exec commands that fetch undeclared
// inputs, so it is counted. Matched by basename to tolerate the varied
// host paths these sockets live at (/var/run, /run, rootless dirs, …).
func isContainerRuntimeSocket(path string) bool {
	if path == "" {
		return false
	}
	base := path
	if i := strings.LastIndexByte(base, '/'); i >= 0 {
		base = base[i+1:]
	}
	switch base {
	case "docker.sock", "containerd.sock", "podman.sock", "crio.sock", "cri-dockerd.sock":
		return true
	}
	return false
}

// signerReadsEnvCredentials reports whether a selected signer authenticates
// with credentials from cilock's environment (the kms provider's AWS chain or
// VAULT_TOKEN, the vault signer), which the wrapped command must then not
// inherit: holding them, it could have the key sign anything.
func signerReadsEnvCredentials(signerProviders map[string]struct{}) bool {
	_, kms := signerProviders["kms"]
	_, vault := signerProviders["vault"]
	return kms || vault
}

// signerKind names the selected signer provider (file, fulcio, kms, spiffe…)
// from the changed --signer-<kind>-* flags. Empty when no provider matched.
func signerKind(signerProviders map[string]struct{}) string {
	kinds := make([]string, 0, len(signerProviders))
	for k := range signerProviders {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	return strings.Join(kinds, ",")
}

// collectionSubjects extracts the in-toto subject set from the signed
// collection result (the RunResult with an empty AttestorName), which is the
// anchor set an uploaded attestation is correlated by. Per-attestor sidecar
// results are skipped — their subjects are the union the collection already
// carries.
func collectionSubjects(results []workflow.RunResult) []options.RunSubject {
	for _, r := range results {
		if r.AttestorName != "" {
			continue
		}
		out := make([]options.RunSubject, 0, len(r.CollectionSubjects))
		for name, ds := range r.CollectionSubjects {
			// ds (the per-iteration range variable, Go 1.22+) is addressable,
			// so the pointer-receiver ToNameMap can be called on it directly.
			digests, err := ds.ToNameMap()
			if err != nil {
				digests = nil
			}
			out = append(out, options.RunSubject{Name: name, Digests: digests})
		}
		sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
		return out
	}
	return nil
}

// attestorOutcomes maps the final attestor set onto ran/skipped/failed
// statuses. The default is "ran"; soft error legs (attestor had nothing to do)
// become "skipped" and fatal legs become "failed", with the leg's error as the
// actionable detail. The commandrun attestor is excluded — its result is
// reported separately under wrapped_command.
func attestorOutcomes(attestors []attestation.Attestor, runErr error) []options.AttestorOutcome {
	type legInfo struct {
		soft   bool
		detail string
	}
	legs := map[string]legInfo{}
	var aggregate *workflow.AttestorRunErrors
	if errors.As(runErr, &aggregate) && aggregate != nil {
		for _, leg := range aggregate.SoftLegs() {
			legs[leg.Attestor] = legInfo{soft: true, detail: legDetail(leg.Err)}
		}
		for _, leg := range aggregate.FatalLegs() {
			legs[leg.Attestor] = legInfo{soft: false, detail: legDetail(leg.Err)}
		}
	}

	var out []options.AttestorOutcome
	for _, a := range attestors {
		name := a.Name()
		if name == attestorCommandRun {
			continue
		}
		oc := options.AttestorOutcome{Name: name, Status: options.AttestorStatusRan}
		if li, ok := legs[name]; ok {
			if li.soft {
				oc.Status = options.AttestorStatusSkipped
				oc.Detail = enrichSkippedDetail(name, li.detail)
			} else {
				oc.Status = options.AttestorStatusFailed
				oc.Detail = li.detail
			}
		}
		out = append(out, oc)
	}
	return out
}

// enrichSkippedDetail makes a skipped attestor's detail actionable. A skipped
// (soft) attestor "ran but had nothing to do" — usually because the external
// tool whose output it records never ran. When the attestor's own soft-error
// message doesn't already name a generator (some emit a generic "no products
// to attest"), append the list of generators that WOULD feed it, sourced from
// the detection registry (attestorExternalGenerators). This turns
// "sbom: skipped (no products to attest)" into
// "sbom: skipped (no products to attest; record an SBOM tool's output —
// cilock does NOT run it — e.g. one of: apko, bom, cdxgen, melange, syft)".
func enrichSkippedDetail(name, detail string) string {
	hinted := withGeneratorHint(name, detail)
	if hinted == detail && detail != "" {
		// The attestor's own message already named what to run.
		return detail
	}
	// Point at the policy guide for this attestor's goal, which says what the
	// wrapped command must write, unless the message already does.
	if next := guideNextStep(name); next != "" && !strings.Contains(hinted, "cilock policy guide") {
		if hinted == "" {
			return next
		}
		return hinted + "; " + next
	}
	return hinted
}

func withGeneratorHint(name, detail string) string {
	gens := attestorExternalGenerators(name)
	if len(gens) == 0 {
		// Self-contained attestor (git, environment): no external generator,
		// so there's nothing actionable to add beyond its own message.
		return detail
	}
	// Don't double up if the attestor's own message already named a generator.
	for _, g := range gens {
		if strings.Contains(detail, g) {
			return detail
		}
	}
	hint := fmt.Sprintf("record an external tool's output (cilock does NOT run it), e.g. one of: %s", strings.Join(gens, ", "))
	if detail == "" {
		return hint
	}
	return detail + "; " + hint
}

// guideNextStep names what the wrapped command must write for an attestor
// the authoring catalog describes, and the guide page that explains it.
func guideNextStep(name string) string {
	a, ok := attestorByName(name)
	if !ok || a.Produce == "" || a.Always {
		return ""
	}
	for _, g := range catalogGoals {
		for _, t := range g.Attestors {
			if t == a.Type {
				return fmt.Sprintf("next: the wrapped command must write %s (cilock policy guide --goal %s)", a.Produce, g.ID)
			}
		}
	}
	return fmt.Sprintf("next: the wrapped command must write %s (cilock policy guide --topic attestors)", a.Produce)
}

// legDetail strips the "attestor <name> failed: " wrapper the workflow layer
// adds and the "soft: " log-reader prefix a SoftError carries, so the summary
// detail reads as the underlying actionable message. The ran/skipped/failed
// status field already conveys the soft-vs-fatal classification.
func legDetail(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if i := strings.Index(msg, "failed: "); i >= 0 {
		msg = msg[i+len("failed: "):]
	}
	msg = strings.TrimPrefix(msg, "soft: ")
	return msg
}

// wrappedCommandOutcome reports the wrapped command's exit code from the
// commandrun attestor, if one was present. Returns nil when cilock wrapped no
// command (sign-only / attest-only style invocation).
func wrappedCommandOutcome(args []string, attestors []attestation.Attestor) *options.WrappedCommand {
	for _, a := range attestors {
		if cr, ok := a.(*commandrun.CommandRun); ok {
			return &options.WrappedCommand{Args: args, ExitCode: cr.ExitCode}
		}
		if rr, ok := a.(*workspaceremote.Attestor); ok {
			return &options.WrappedCommand{Args: []string{"--remote", rr.WorkspaceID, rr.Step}, ExitCode: rr.ExitCode}
		}
	}
	return nil
}

// softenAutoAddedLegs demotes to a warning the failure of every attestor that
// auto-detection attached: one the operator did not name with -a and that is
// not a default. A detection-only catalog entry attaches the format attestor
// its tool can emit (node --test → test-results), but the tool writes that
// report only when asked to, so a passing run with no report used to exit 1
// on evidence nobody requested. An attestor the operator named keeps its own
// no-evidence contract (sarif and test-results fail), and the verifier still
// refuses any policy that requires the evidence this run did not produce.
//
// The aggregate's legs are rewritten in place, so a wrapper around runErr
// sees the same classification as the summary and the exit code.
func softenAutoAddedLegs(runErr error, autoAdded []string) error {
	var aggregate *workflow.AttestorRunErrors
	if len(autoAdded) == 0 || !errors.As(runErr, &aggregate) || aggregate == nil {
		return runErr
	}
	for i, leg := range aggregate.Legs {
		if !slices.Contains(autoAdded, leg.Attestor) || attestation.IsSoftError(leg.Err) {
			continue
		}
		aggregate.Legs[i].Err = attestation.NewSoftError(fmt.Sprintf(
			"%v (attached by auto-detection; pass -a %s to require it)", leg.Err, leg.Attestor))
	}
	return runErr
}

// softenDefaultGitWithoutRepo demotes the git attestor's "not a repository"
// failure to a warning when git ran only because it is a default (the operator
// passed no -a). A launch workspace or an unpacked tarball has no repository,
// so there is nothing for git to observe, and the command it wrapped already
// succeeded and was signed (#15244). No git attestation is recorded, so a
// policy step that requires one still fails with a missing attestation: the
// absence is the signal, and the policy decides whether it matters.
//
// It stays fatal when the operator named attestors (even git: that is a
// request), and for every other git failure (a repository that exists but
// cannot be read is a failed observation, not an absent one).
func softenDefaultGitWithoutRepo(runErr error, attestationsDefaulted bool) error {
	var aggregate *workflow.AttestorRunErrors
	if !attestationsDefaulted || !errors.As(runErr, &aggregate) || aggregate == nil {
		return runErr
	}
	for i, leg := range aggregate.Legs {
		if leg.Attestor != attestorNameGit || attestation.IsSoftError(leg.Err) || !errors.Is(leg.Err, gogit.ErrRepositoryNotExists) {
			continue
		}
		aggregate.Legs[i].Err = attestation.NewSoftError(
			"git: the working directory is not a git repository, so no git attestation was recorded " +
				"(git is a default attestor); a policy that requires git evidence will refuse this run. " +
				"Pass -a git to make this fatal, or -a with the attestors you want to drop the default set")
	}
	return runErr
}

// classifyAttestorRunError splits a workflow.Run error into the two classes
// finding #221 calls for: soft (attestor had nothing to do — exit 0,
// warn-level log under a "Warnings:" header) and fatal (contract violation —
// non-zero exit, error-level log under an "Errors:" header).
//
// When the deferred error is NOT a *workflow.AttestorRunErrors (e.g. a
// signer or sidecar error returned earlier in the run pipeline), the error
// is treated as fatal and returned unchanged.
func classifyAttestorRunError(runErr error) error {
	var aggregate *workflow.AttestorRunErrors
	if !errors.As(runErr, &aggregate) || aggregate == nil {
		// Not an aggregate — propagate as fatal. Pre-workflow errors
		// (signer load, key parse) and any other error type land here.
		return runErr
	}

	softLegs := aggregate.SoftLegs()
	fatalLegs := aggregate.FatalLegs()

	// Surface soft legs as warnings BEFORE the (possibly) fatal exit so
	// CI logs always show the full picture, even when something also
	// went wrong.
	if len(softLegs) > 0 {
		log.Warn("Warnings:")
		for _, leg := range softLegs {
			log.Warnf("  - %q", leg.Err)
		}
	}

	if len(fatalLegs) > 0 {
		// Build a new aggregate containing only the fatal legs so the
		// returned error message reflects what actually drove the exit
		// code. log.Errorf separately so the "Errors:" header is
		// visible whether or not the caller has a top-level error log.
		log.Error("Errors:")
		for _, leg := range fatalLegs {
			log.Errorf("  - %q", leg.Err)
		}
		return &workflow.AttestorRunErrors{Legs: fatalLegs}
	}

	// Only soft legs — exit 0.
	return nil
}

// detectionSidecarEnv set to "1" writes the detection sidecar.
const detectionSidecarEnv = "CILOCK_DETECTION_SIDECAR"

// emitDetectionSidecar computes the pre-gate detection plan against
// the wrapped command's argv + current process env + working dir, and
// writes it as <outfile>.detection.json. The sidecar is informational
// only — it documents what cilock's auto-detection *would* have fired
// for this invocation, independent of which attestors actually ran in
// this run.
//
// Shadow-mode by design: the sidecar adds zero behavioral change to
// the existing run. Verifiers and LLM consumers can read it; ignore-
// it-completely is also fine. Once cilock run --auto lands, the
// same plan will drive which attestors actually fire.
//
// Opt-in since #24940: written by default, the sidecar sat beside the
// envelope as a second *.json, so a glob upload of the outfiles posted it to
// Archivista and other tooling had to skip it by name. Nothing reads it.
func emitDetectionSidecar(outfile string, args []string, traced bool) error {
	if os.Getenv(detectionSidecarEnv) != "1" {
		// Nothing at the sidecar path is touched: it can hold anything,
		// another run's signed envelope included.
		return nil
	}
	if len(args) == 0 {
		// Plan-without-command is meaningless; nothing to evaluate.
		return nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("get cwd: %w", err)
	}
	env := make(map[string]string, 64)
	for _, kv := range os.Environ() {
		eq := indexByte(kv, '=')
		if eq < 0 {
			continue
		}
		env[kv[:eq]] = kv[eq+1:]
	}
	plan := detection.RunPrePlan(detection.PrePlan{
		Argv:   args,
		Env:    env,
		Cwd:    cwd,
		Traced: traced,
		// The sidecar changes nothing the run does, so it never goes to the
		// network for itself (#24880): it shows a cloud detector only when
		// this run's own auto-detection already asked.
		NoNetworkProbes: true,
	})
	rec := detection.RecommendTrace(detection.Default(), plan)
	envelope := map[string]any{
		"schema_version":       "cilock.detection/v0.1-shadow",
		"plan":                 plan,
		"trace_recommendation": rec,
	}
	bytes, err := json.MarshalIndent(envelope, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outfile+".detection.json", bytes, 0o600)
}

// indexByte is a tiny stdlib-free helper so we don't pull strings.IndexByte
// in just for this. Kept inline because it's clearer than fanning out.
func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}

// warnEmptyProductBundle logs a triple-line warning when:
//
//   - cilock wrapped a command (commandrun attestor present)
//   - the command exited 0 (or ignore-exit-code is in play, but even
//     then the build "succeeded" enough to reach product attestation)
//   - the product set is empty
//   - the trace observed >0 writes — i.e., something WAS dropped
//     during classification rather than the build genuinely emitting
//     nothing
//
// Conditions chosen so the warning fires on the silent-failure case
// (cache pattern ate everything) but stays quiet when the user
// genuinely ran a no-op or non-build command. The warning prints
// before the bundle is written, on stderr; the run still completes
// (the attestation is the real artifact, even if empty).
// collectCaptureGaps compares what each attestor ACTUALLY emitted against the
// capture expectations its detector.yaml contract declares, returning the
// run-level delta (nil when no attestor in the run declared any expectation).
//
// Attestors that failed or were skipped are excluded: when an attestor errored
// the error is the signal, and stacking "you didn't capture X" on top of "the
// attestor blew up" is noise that buries both. The subject keys read here are
// the attestor's own un-namespaced keys — the same form the contract prefixes
// are written against, NOT the "<predicate-type>/<key>" form Collection.Subjects
// produces.
//
// additionalSubjects are the operator's own --subjects entries (the
// pre-existing escape hatch — never the recommended remedy; guidance text
// points at workflow changes, not flags). They are passed through with their
// PROVENANCE intact rather than merged into each attestor's keys: a
// when-available expectation is about whether the RUN's evidence is findable
// by that identifier, so a supplied subject closes it (warning past a closed
// gap trains people to ignore the signal) — but an always expectation is a
// claim about what THE ATTESTOR emits on every run, and a pasted value must
// not mask an attestor that failed to emit it (a false Complete() report).
func collectCaptureGaps(attestors []attestation.Attestor, runErr error, additionalSubjects map[string]cryptoutil.DigestSet) *detection.CaptureReport {
	supplied := make([]string, 0, len(additionalSubjects))
	for k := range additionalSubjects {
		supplied = append(supplied, k)
	}

	unhealthy := map[string]bool{}
	var aggregate *workflow.AttestorRunErrors
	if errors.As(runErr, &aggregate) && aggregate != nil {
		for _, leg := range aggregate.SoftLegs() {
			unhealthy[leg.Attestor] = true
		}
		for _, leg := range aggregate.FatalLegs() {
			unhealthy[leg.Attestor] = true
		}
	}

	emitted := map[string][]string{}
	for _, a := range attestors {
		name := a.Name()
		if unhealthy[name] {
			continue
		}
		subjecter, ok := a.(attestation.Subjecter)
		if !ok {
			continue
		}
		subjects := subjecter.Subjects()
		keys := make([]string, 0, len(subjects))
		for k := range subjects {
			keys = append(keys, k)
		}
		emitted[name] = keys
	}

	report := detection.BuildCaptureReportSupplemented(emitted, supplied)
	if len(report.Attestors) == 0 {
		// Nothing declared an expectation, so there is nothing to report. Return
		// nil rather than an empty report: an empty report in the JSON summary
		// would read as "capture verified, no gaps", which is a stronger claim
		// than "nobody checked".
		return nil
	}
	return report
}

// warnCaptureGaps prints one actionable warning per gap at NORMAL verbosity —
// a capture gap the user never sees is the failure this whole mechanism exists
// to fix, so it must not sit behind -v. It never returns an error and never
// influences the exit code.
func warnCaptureGaps(report *detection.CaptureReport) {
	if report == nil || len(report.Gaps) == 0 {
		return
	}
	for _, gap := range report.Gaps {
		// One log call per line: the structured logger collapses an embedded
		// newline into a literal "\n" inside a single logfmt field, which buries
		// the remedy. Same shape as warnEmptyProductBundle below.
		for _, line := range gap.WarningLines() {
			log.Warnf("%s", line)
		}
	}
}

func warnEmptyProductBundle(attestors []attestation.Attestor) {
	var prod *product.Attestor
	var cmd *commandrun.CommandRun
	for _, a := range attestors {
		if p, ok := a.(*product.Attestor); ok {
			prod = p
		}
		if c, ok := a.(*commandrun.CommandRun); ok {
			cmd = c
		}
	}
	// Required state: a command ran, it exited 0, and we have a
	// product attestor we can interrogate.
	if prod == nil || cmd == nil {
		return
	}
	if cmd.ExitCode != 0 {
		return
	}
	if len(prod.Products()) > 0 {
		return
	}
	dropped := prod.DroppedByClassification()
	if dropped == 0 {
		// Trace observed no writes — this isn't the silent-drop
		// failure; the operator simply ran a command that didn't
		// produce files. Stay quiet.
		return
	}
	log.Warnf("command exited 0 and traced %d file write(s), but all were classified as cache or filtered out.", dropped)
	log.Warnf("products set is empty — the signed envelope will NOT include any binary subject.")
	log.Warnf("Check: build output path vs --workingdir, --attestor-product-include-glob, --cache-allow-pattern <pattern>")
}

// requireProductPaths refuses, for --require-product-path, a run whose
// product attestor recorded no leaf at or under each wanted path, or whose
// wanted path is, or is under, a symlink in workdir (the working directory
// when empty): a dependent would get a link, not the bytes. Leaves, as in
// requireProductSubject, are what the product subject commits to. It runs
// before anything is written or uploaded.
func requireProductPaths(attestors []attestation.Attestor, want []string, workdir string) error {
	if len(want) == 0 {
		return nil
	}
	if workdir == "" {
		wd, err := os.Getwd()
		if err != nil {
			return fmt.Errorf("--require-product-path: %w", err)
		}
		workdir = wd
	}
	var leaves []product.ProductLeaf
	found := false
	for _, a := range attestors {
		if p, ok := a.(*product.Attestor); ok {
			leaves, found = p.Leaves(), true
			break
		}
	}
	if !found {
		return errors.New("--require-product-path: no product attestor ran, so no product could be recorded")
	}
	for _, w := range want {
		if strings.TrimSpace(w) == "" {
			// An unset variable ("$ARTIFACT") must not become ".", which
			// every leaf satisfies.
			return errors.New("--require-product-path: an empty path names no product; pass . for the working directory")
		}
		if slices.Contains(strings.Split(filepath.ToSlash(w), "/"), "..") {
			// Cleaning first would fold build/../dist/app into dist/app and
			// hide a symlink at build.
			return fmt.Errorf("--require-product-path: %s has a .. component; name the path from the working directory", w)
		}
		w = path.Clean(filepath.ToSlash(w))
		if link := symlinkOnPath(workdir, w); link != "" {
			return fmt.Errorf("--require-product-path: %s is a symlink, so %s is not the bytes the command wrote; "+
				"refusing to write or upload the attestation", link, w)
		}
		if !slices.ContainsFunc(leaves, func(l product.ProductLeaf) bool { return productLeafUnder(l.Path, w) }) {
			return fmt.Errorf("--require-product-path: the product attestor recorded nothing at %s, so the command did not produce it; "+
				"refusing to write or upload the attestation", w)
		}
	}
	return nil
}

// symlinkOnPath is the first of workdir/rel's components, rel itself
// included, that is a symlink, or "".
func symlinkOnPath(workdir, rel string) string {
	if rel == "." {
		return ""
	}
	dir := workdir
	for _, part := range strings.Split(rel, "/") {
		dir = filepath.Join(dir, part)
		if fi, err := os.Lstat(dir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return dir
		}
	}
	return ""
}

// productLeafUnder reports whether leaf is want or below it ("." holds every leaf).
func productLeafUnder(leaf, want string) bool {
	p := path.Clean(filepath.ToSlash(leaf))
	return want == "." || p == want || strings.HasPrefix(p, want+"/")
}

// requireProductSubject reports whether the run produced a product subject,
// for --require-products.
//
// The test is the attestor's Merkle LEAVES, not its product map: the leaves are
// exactly what the tree root commits to, and the tree root is what becomes the
// product subject of the collection. A product the tree could not carry (an
// entry with no content digest) is not a subject, so counting the map instead
// would pass a run whose subject digest is still the hash of nothing.
func requireProductSubject(attestors []attestation.Attestor) error {
	for _, a := range attestors {
		p, ok := a.(*product.Attestor)
		if !ok {
			continue
		}
		if len(p.Leaves()) > 0 {
			return nil
		}
		return fmt.Errorf("--require-products: the product attestor recorded no artifact, "+
			"so this attestation would carry no product subject and could not identify what the step produced "+
			"(%d file(s) were dropped by cache/glob classification). "+
			"Refusing to write or upload it. Check the command's output path against --workingdir, "+
			"--attestor-product-include-glob and --cache-allow-pattern", p.DroppedByClassification())
	}
	return fmt.Errorf("--require-products: no product attestor ran, so nothing could record a product subject " +
		"(was it dropped with --no-default-attestor product?)")
}
