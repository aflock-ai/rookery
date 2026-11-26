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

// Package nix is the nix attestor. It records, for the Nix profile a step ran
// with, the profile's resolved store path, the closure behind it, and for every
// path in that closure the narHash RECOMPUTED from the bytes in the store next
// to the narHash Nix's database claims. It also records the sha256 of the
// commit's flake.lock and the trust settings of nix.conf.
//
// A store path name is a hash of how a path was built, not of what is in it
// (input-addressed paths), and the database that holds the narHashes is
// root-writable. Neither is evidence about content. The recomputed narHash is:
// it is the sha256 of the NAR serialization of the path as it is on disk now.
// Both values are recorded and a difference is a recorded fact, never an error.
//
// The attestor records facts and never a verdict: whether the closure is the
// approved one is for policy.
package nix

import (
	"crypto"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/invopop/jsonschema"
)

//go:embed detector.yaml
var detectorYAML []byte

const (
	Name    = "nix"
	Type    = "https://aflock.ai/attestations/nix/v0.1"
	RunType = attestation.PreMaterialRunType

	// DefaultStoreDir is where Nix keeps the store unless it was built with another prefix.
	DefaultStoreDir = "/nix/store"
	// DefaultFlakeLock is looked for in the working directory.
	DefaultFlakeLock = "flake.lock"

	// SubjectClosure and SubjectFlakeLock are the subject names. Each subject's digest is a sha256:
	// the closure digest, and the flake.lock's own bytes.
	SubjectClosure   = "nix:closure"
	SubjectFlakeLock = "nix:flake-lock"

	// Where the profile came from.
	SourceFlag        = "flag"
	SourceNixProfiles = "NIX_PROFILES"

	maxWorkers   = 8
	hashBatch    = 200
	maxGapDetail = 5
)

func init() {
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor { return New() },
		registry.StringConfigOption(
			"profile",
			"Nix profile the step runs with, for example /nix/var/nix/profiles/default. If empty: the NIX_PROFILES entries. A step with no profile records none.",
			"",
			func(a attestation.Attestor, val string) (attestation.Attestor, error) {
				att, ok := a.(*Attestor)
				if !ok {
					return a, fmt.Errorf("invalid attestor type: %T", a)
				}
				att.profileFlag = val
				return att, nil
			},
		),
		registry.StringConfigOption(
			"flake-lock",
			"Path to the commit's flake.lock, relative to the working directory.",
			DefaultFlakeLock,
			func(a attestation.Attestor, val string) (attestation.Attestor, error) {
				att, ok := a.(*Attestor)
				if !ok {
					return a, fmt.Errorf("invalid attestor type: %T", a)
				}
				att.flakeLockFlag = val
				return att, nil
			},
		),
	)
	detection.Register(Name, detectorYAML)
}

var (
	_ attestation.Attestor  = (*Attestor)(nil)
	_ attestation.Subjecter = (*Attestor)(nil)
)

// Attestor is the nix predicate.
type Attestor struct {
	// NixVersion is the first line of `nix-store --version`.
	NixVersion string `json:"nixVersion,omitempty"`
	// NixStore is the binary the closure was read with.
	NixStore *Binary `json:"nixStore,omitempty"`
	// StoreDir is the store the paths are in, when something established it: declared by NIX_STORE_DIR or
	// verified by where the trusted nix-store lies. Absent when it was only assumed.
	StoreDir string `json:"storeDir,omitempty"`
	// Profile is the profile that was recorded; absent when the closure roots came from PATH alone.
	Profile *Profile `json:"profile,omitempty"`
	// Profiles is every profile that resolved, in the order they were named, each with the store object it
	// resolved to. Profile is the last of them.
	Profiles []Profile `json:"profiles,omitempty"`
	// MissingProfiles are the profiles NIX_PROFILES named that do not exist or are not in the store. The shell
	// setup Nix installs names ~/.nix-profile whether or not it exists, so one missing is recorded, not an error.
	MissingProfiles []string `json:"missingProfiles"`
	// Roots are the store paths the closure was computed from. NIX_PROFILES can list several profiles; every
	// one that resolves into the store is a root, and Profile is the last of them.
	Roots []string `json:"roots,omitempty"`
	// FlakeLock is the commit's lock; absent when there is none.
	FlakeLock *FlakeLock `json:"flakeLock,omitempty"`
	// ClosureDigest is the sha256 over every closure path and its RECOMPUTED narHash, sorted by path, one
	// "<path> <hex>\n" line each. It is empty when any path could not be hashed, because a digest over a
	// partial closure would read as a whole one.
	ClosureDigest string `json:"closureDigest,omitempty"`
	ClosureCount  int    `json:"closureCount"`
	// NarHashMismatches counts closure paths whose recomputed narHash differs from the database's.
	NarHashMismatches int `json:"narHashMismatches"`
	// NarBytes is the total length of the NAR serializations hashed, the closure's size as Nix counts it.
	NarBytes int64 `json:"narBytes,omitempty"`
	// Closure lists every path, sorted by path.
	Closure []ClosurePath `json:"closure"`
	// Conf is the trust configuration Nix ran with.
	Conf Trust `json:"nixConf"`
	// Gaps say what could not be recorded and why. A policy that needs a closure refuses a record with gaps
	// that cover it.
	Gaps []string `json:"gaps,omitempty"`

	subjects map[string]cryptoutil.DigestSet

	// Inputs.
	profileFlag   string
	flakeLockFlag string

	// Seams for tests. The zero values are the real thing.
	getenv   lookupFunc
	storeDir string
	// confDir replaces /etc/nix as the default system configuration directory.
	confDir string
	// rootsIncomplete is set when a profile that was asked for or found could not be used, so the closure of what
	// remains is not the closure of the environment.
	rootsIncomplete bool
	// afterProfileResolved runs once a profile link has been resolved and before it is resolved again to be
	// sure it did not change. Tests use it to change the link in between.
	afterProfileResolved func()
	// storePhys is the store directory as the filesystem has it, resolved once for the attestation.
	storePhys string
	tool      storeTool
	// nixStoreBin replaces the lookup of a trusted nix-store; binCandidates replaces its fixed locations.
	nixStoreBin   func() (string, error)
	binCandidates []string
	narOpt        *narOptions
	workers       int
}

// Binary is a program the attestor ran, by where it was found and the digest of its bytes.
type Binary struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Profile is the profile the step ran with.
type Profile struct {
	// Path is the profile as named: the flag or the environment entry.
	Path string `json:"path,omitempty"`
	// Source is flag or NIX_PROFILES.
	Source string `json:"source"`
	// StorePath is the store object the profile resolves to, after every link on the way is followed by the
	// filesystem and the result is checked to be a store object, as the filesystem names it.
	StorePath string `json:"storePath,omitempty"`
}

// ClosurePath is one path in the closure. NarHash is the database's claim and
// NarHashRecomputed is what the bytes in the store hash to, both as lowercase
// hex of the sha256 of the NAR.
type ClosurePath struct {
	Path              string `json:"path"`
	NarHash           string `json:"narHash,omitempty"`
	NarHashRecomputed string `json:"narHashRecomputed,omitempty"`
	// NarHashMismatch is true when the path was hashed and the database's value is absent or different.
	NarHashMismatch bool   `json:"narHashMismatch"`
	NarSize         int64  `json:"narSize,omitempty"`
	Error           string `json:"error,omitempty"`
}

// New returns the attestor with its defaults.
func New() *Attestor {
	return &Attestor{flakeLockFlag: DefaultFlakeLock}
}

// Name implements attestation.Attestor.
func (a *Attestor) Name() string { return Name }

// Type implements attestation.Attestor.
func (a *Attestor) Type() string { return Type }

// RunType implements attestation.Attestor.
func (a *Attestor) RunType() attestation.RunType { return RunType }

// Schema implements attestation.Attestor.
func (a *Attestor) Schema() *jsonschema.Schema { return jsonschema.Reflect(a) }

// Subjects implements attestation.Subjecter.
func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet { return a.subjects }

// lookup is os.LookupEnv, or the test seam: a variable set to nothing is not the same as one that is not set.
func (a *Attestor) lookup(k string) (string, bool) {
	if a.getenv != nil {
		return a.getenv(k)
	}
	return os.LookupEnv(k)
}

// declaredStore is the store directory something has said: NIX_STORE_DIR as the step had it. The default
// /nix/store is what the code assumes when checking paths, not something the record may claim; the record
// names the store only when it was declared or verified.
func (a *Attestor) declaredStore() string {
	if a.storeDir != "" {
		return a.storeDir
	}
	if v, set := a.lookup("NIX_STORE_DIR"); set {
		return v
	}
	return ""
}

// store is the store directory a profile's object is judged against: the test seam, else the one Nix is set up
// with through NIX_STORE_DIR, else the default prefix, read as the filesystem reads it (every link followed and
// every ".." applied in order) so that the objects named under it are the ones that exist. The default is not
// recorded as the host's store: a profile that resolves to a real object directly under it is what establishes
// that (see resolve).
func (a *Attestor) store() string {
	if a.storePhys != "" {
		return a.storePhys
	}
	dir := DefaultStoreDir
	if a.storeDir != "" {
		dir = a.storeDir
	} else if v, set := a.lookup("NIX_STORE_DIR"); set && v != "" {
		dir = v
	}
	if phys, err := filepath.EvalSymlinks(dir); err == nil {
		dir = phys
	}
	a.storePhys = dir
	return dir
}

func (a *Attestor) gap(format string, args ...any) {
	a.Gaps = append(a.Gaps, fmt.Sprintf(format, args...))
}

// Attest reads the environment. Nothing it cannot read is an error: it is a
// gap in the record, so a host without Nix still signs an honest "no closure".
func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	a.reset()

	conf, confGaps := readTrust(a.lookup, a.confDir, ctx.WorkingDir())
	a.Conf = conf
	a.Gaps = append(a.Gaps, confGaps...)

	a.readFlakeLock(ctx)

	roots := a.resolveRoots(ctx.WorkingDir())
	a.Roots = roots
	switch {
	case len(roots) == 0:
	case !conf.complete:
		// Some configuration Nix would read is not in the record, so the effective settings, the store
		// selector among them, are unknown: nothing is asked of a store that may not be this host's.
		a.gap("the Nix configuration was not read completely, so no closure is claimed")
	default:
		if why := a.storeUntied(); why != "" {
			a.gap("%s", why)
		} else {
			a.readClosure(ctx, roots)
		}
	}

	a.buildSubjects()
	return nil
}

func (a *Attestor) reset() {
	a.NixVersion, a.NixStore, a.Profile, a.Profiles, a.Roots, a.FlakeLock = "", nil, nil, nil, nil, nil
	a.ClosureDigest, a.ClosureCount, a.NarHashMismatches, a.NarBytes = "", 0, 0, 0
	a.Closure, a.Conf, a.Gaps, a.subjects = []ClosurePath{}, Trust{}, nil, nil
	a.MissingProfiles = []string{}
	a.rootsIncomplete = false
	a.storePhys = ""
	a.StoreDir = a.declaredStore()
}

func (a *Attestor) readFlakeLock(ctx *attestation.AttestationContext) {
	explicit := a.flakeLockFlag != "" && a.flakeLockFlag != DefaultFlakeLock
	name := a.flakeLockFlag
	if name == "" {
		name = DefaultFlakeLock
	}
	full, placed := stepPath(ctx.WorkingDir(), name)
	if !placed {
		a.gap("flake lock %s is a relative path and the step's working directory is not known", name)
		return
	}
	shown := name
	if filepath.IsAbs(name) {
		if rel, err := filepath.Rel(ctx.WorkingDir(), name); err == nil && !strings.HasPrefix(rel, "..") {
			shown = rel
		}
	}
	// The checkout's own files are opened inside the checkout, whether the default name or a path under it
	// was configured: a link out of it is the runner's file. A path elsewhere is the operator's choice.
	within := ""
	if rel, err := filepath.Rel(ctx.WorkingDir(), full); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		within = ctx.WorkingDir()
	}
	fl, err := readFlakeLock(full, filepath.ToSlash(shown), within)
	if err != nil {
		if os.IsNotExist(err) {
			if explicit {
				a.gap("flake lock %s does not exist", shown)
			}
			return
		}
		a.gap("flake lock: %v", err)
	}
	a.FlakeLock = fl
}

func (a *Attestor) buildSubjects() {
	a.subjects = map[string]cryptoutil.DigestSet{}
	if a.ClosureDigest != "" {
		a.subjects[SubjectClosure] = cryptoutil.DigestSet{{Hash: crypto.SHA256}: a.ClosureDigest}
	}
	if a.FlakeLock != nil {
		a.subjects[SubjectFlakeLock] = cryptoutil.DigestSet{{Hash: crypto.SHA256}: a.FlakeLock.SHA256}
	}
}
