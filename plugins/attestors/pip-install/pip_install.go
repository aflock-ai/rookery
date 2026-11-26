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

// Package pipinstall provides a post-product attestor that captures metadata
// about Python packages installed via pip. It records the installed packages,
// their versions, install types (wheel vs sdist), and dependency trees.
//
// This attestor runs after the pip install command completes and inspects
// the resulting Python environment to build a comprehensive picture of
// what was installed.
package pipinstall

import (
	"bufio"
	"crypto"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/invopop/jsonschema"
)

//go:embed detector.yaml
var detectorYAML []byte

const (
	Name    = "pip-install"
	Type    = "https://aflock.ai/attestations/pip-install/v0.1"
	RunType = attestation.PostProductRunType
)

var (
	_ attestation.Attestor  = &Attestor{}
	_ attestation.Subjecter = &Attestor{}
)

func init() {
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor {
		return New()
	})
	detection.Register(Name, detectorYAML)
}

// PackageInfo describes a single installed Python package.
type PackageInfo struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	InstallType string   `json:"installType,omitempty"` // "wheel", "sdist", or "editable"
	Location    string   `json:"location,omitempty"`    // install path
	Requires    []string `json:"requires,omitempty"`    // direct dependencies
	RequiredBy  []string `json:"requiredBy,omitempty"`  // reverse dependencies
	HomePage    string   `json:"homePage,omitempty"`    // project URL
	Author      string   `json:"author,omitempty"`      // package author
	License     string   `json:"license,omitempty"`     // declared license
	HasSetupPy  bool     `json:"hasSetupPy,omitempty"`  // a setup.py for this package was found+analyzed
	HasCmdClass bool     `json:"hasCmdClass,omitempty"` // that setup.py referenced cmdclass
	// Installer is the tool that installed this dist, read verbatim from
	// <dist-info>/INSTALLER (e.g. "pip", "poetry", "uv"). It is NOT a log
	// snippet — the attestor does not capture pip stdout.
	Installer string `json:"installer,omitempty"`
}

// SetupPyAnalysis contains static analysis results for a setup.py file.
type SetupPyAnalysis struct {
	Path            string   `json:"path"`
	SuspiciousCalls []string `json:"suspiciousCalls,omitempty"` // exec, eval, subprocess, etc.
	NetworkImports  []string `json:"networkImports,omitempty"`  // urllib, requests, socket, etc.
	EncodedPayloads bool     `json:"encodedPayloads,omitempty"` // base64, hex strings
	FileOperations  []string `json:"fileOperations,omitempty"`  // writes to sensitive paths
}

// PickleAnalysis captures the contents of a pickle file by disassembling
// its bytecode with pickletools. This reveals what the pickle does WITHOUT
// executing it. Dangerous opcodes (REDUCE, GLOBAL, INST) indicate the
// pickle will execute arbitrary code when loaded.
type PickleAnalysis struct {
	Path         string   `json:"path"`
	Size         int64    `json:"size"`
	HasReduce    bool     `json:"hasReduce"`              // REDUCE opcode = calls a callable
	HasGlobal    bool     `json:"hasGlobal"`              // GLOBAL opcode = imports a module
	HasInst      bool     `json:"hasInst"`                // INST opcode = creates an instance
	HasStack     bool     `json:"hasStack"`               // STACK_GLOBAL = Python 3 module import
	DangerousOps []string `json:"dangerousOps,omitempty"` // list of dangerous opcodes found
	GlobalRefs   []string `json:"globalRefs,omitempty"`   // what modules/functions are referenced
	IsSafe       bool     `json:"isSafe"`                 // true if no code execution opcodes
	Error        string   `json:"error,omitempty"`        // if analysis failed
}

// InstalledFileAnalysis contains static analysis results for installed .py files.
type InstalledFileAnalysis struct {
	SuspiciousImports []string         `json:"suspiciousImports,omitempty"` // sys.meta_path, atexit.register, codecs.register
	SubprocessInInit  []string         `json:"subprocessInInit,omitempty"`  // subprocess/os.system in __init__.py files
	NetworkInInit     []string         `json:"networkInInit,omitempty"`     // socket/urllib/requests in __init__.py
	PickleFiles       []string         `json:"pickleFiles,omitempty"`       // .pkl, .pickle, .pt files found
	PickleAnalysis    []PickleAnalysis `json:"pickleAnalysis,omitempty"`    // deep analysis of pickle contents
	PthFiles          []string         `json:"pthFiles,omitempty"`          // .pth files in site-packages
	TotalPyFiles      int              `json:"totalPyFiles"`                // count of .py files installed
}

// PyprojectAnalysis contains build backend analysis from pyproject.toml files.
type PyprojectAnalysis struct {
	BuildBackend    string   `json:"buildBackend,omitempty"`
	BuildRequires   []string `json:"buildRequires,omitempty"`
	IsCustomBackend bool     `json:"isCustomBackend,omitempty"`
}

// PEP740Status records whether a package has a PEP 740 attestation on PyPI.
type PEP740Status struct {
	Package        string `json:"package"`
	Version        string `json:"version"`
	HasAttestation bool   `json:"hasAttestation"`
	AttestationURL string `json:"attestationUrl,omitempty"`
	// Signer identity from Sigstore certificate / Trusted Publisher
	PublisherKind  string `json:"publisherKind,omitempty"`  // "GitHub", "GitLab", etc.
	Repository     string `json:"repository,omitempty"`     // e.g. "psf/requests"
	Workflow       string `json:"workflow,omitempty"`       // e.g. "publish.yml"
	Environment    string `json:"environment,omitempty"`    // e.g. "publish"
	SignerIdentity string `json:"signerIdentity,omitempty"` // full workflow URL
}

// Attestor captures pip install metadata.
type Attestor struct {
	PipVersion            string                 `json:"pipVersion"`
	PythonVersion         string                 `json:"pythonVersion"`
	Packages              []PackageInfo          `json:"packages"`
	SetupPyAnalysis       []SetupPyAnalysis      `json:"setupPyAnalysis,omitempty"`
	TotalInstalled        int                    `json:"totalInstalled"`
	InstalledFileAnalysis *InstalledFileAnalysis `json:"installedFileAnalysis,omitempty"`
	PyprojectAnalysis     []PyprojectAnalysis    `json:"pyprojectAnalysis,omitempty"`
	PEP740Verification    []PEP740Status         `json:"pep740Verification,omitempty"`

	// unexported: target package to focus analysis on
	targetPackage string
}

type Option func(*Attestor)

func WithTargetPackage(pkg string) Option {
	return func(a *Attestor) {
		a.targetPackage = pkg
	}
}

func New(opts ...Option) *Attestor {
	a := &Attestor{}
	for _, opt := range opts {
		opt(a)
	}
	return a
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }
func (a *Attestor) Data() *Attestor              { return a }
func (a *Attestor) Schema() *jsonschema.Schema   { return jsonschema.Reflect(a) }

func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	subjects := make(map[string]cryptoutil.DigestSet)
	for _, pkg := range a.Packages {
		// Create a subject identifier for each installed package
		subjectName := fmt.Sprintf("pip://%s@%s", pkg.Name, pkg.Version)
		digest, err := cryptoutil.CalculateDigestSetFromBytes(
			[]byte(fmt.Sprintf("%s==%s", pkg.Name, pkg.Version)),
			[]cryptoutil.DigestValue{{Hash: crypto.SHA256}},
		)
		if err == nil {
			subjects[subjectName] = digest
		}
	}
	return subjects
}

// resolvePipLauncher picks the pip launcher to shell out to. It prefers the
// canonical Python 3 launcher `pip3`, then bare `pip`, then `python3 -m pip`.
// Many environments (macOS/Homebrew, slim CI images) ship `pip3` but no bare
// `pip` on PATH; calling bare `pip` there fails with "command not found" and
// the attestor silently produces an empty package list. The returned (name,
// prefixArgs) are prepended to each pip subcommand's args.
func resolvePipLauncher() (name string, prefixArgs []string) {
	for _, cand := range []string{"pip3", "pip"} {
		if _, err := exec.LookPath(cand); err == nil {
			return cand, nil
		}
	}
	if _, err := exec.LookPath("python3"); err == nil {
		return "python3", []string{"-m", "pip"}
	}
	// Last resort: bare pip. exec will surface the not-found error to callers,
	// which treat it as non-fatal (empty package list).
	return "pip", nil
}

// pipCommand builds an *exec.Cmd that runs the resolved pip launcher with args.
func pipCommand(args ...string) *exec.Cmd {
	name, prefix := resolvePipLauncher()
	return exec.Command(name, append(prefix, args...)...) //nolint:gosec
}

func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	// Get pip and python versions. Use the resolved launcher so `pip --version`
	// works on PATHs that only carry pip3 / python3 -m pip.
	a.PipVersion = "unknown"
	if out, err := pipCommand("--version").Output(); err == nil {
		a.PipVersion = strings.TrimSpace(string(out))
	}
	a.PythonVersion = runQuiet("python3", "--version")

	// Get list of installed packages as JSON
	packages, err := getInstalledPackages()
	if err != nil {
		log.Debugf("pip-install: failed to list packages: %v", err)
		return nil // non-fatal - we still produce an attestation
	}

	a.Packages = packages
	a.TotalInstalled = len(packages)

	// Look for setup.py files in pip's download/build cache
	a.SetupPyAnalysis = findAndAnalyzeSetupPy(ctx.WorkingDir())

	// Populate per-package provenance fields from on-disk markers and the
	// setup.py analysis. Order matters: correlate setup.py FIRST so HasSetupPy
	// is set before populateDiskMarkers consults it for the InstallType
	// build-evidence fallback.
	for i := range a.Packages {
		a.Packages[i] = correlateSetupPy(a.Packages[i], a.SetupPyAnalysis)
		a.Packages[i] = populateDiskMarkers(a.Packages[i])
	}

	// Analyze installed .py files in site-packages
	a.InstalledFileAnalysis = analyzeInstalledFiles()

	// Analyze pyproject.toml build backends
	a.PyprojectAnalysis = findAndAnalyzePyproject()

	// Check PEP 740 attestations for installed packages
	a.PEP740Verification = checkPEP740Attestations(packages)

	return nil
}

// getInstalledPackages uses pip list --format=json and pip show to get
// detailed info about installed packages.
func getInstalledPackages() ([]PackageInfo, error) {
	out, err := pipCommand("list", "--format=json").Output()
	if err != nil {
		return nil, fmt.Errorf("pip list: %w", err)
	}

	var pipList []struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(out, &pipList); err != nil {
		return nil, fmt.Errorf("parse pip list: %w", err)
	}

	packages := make([]PackageInfo, 0, len(pipList))
	for _, p := range pipList {
		pkg := PackageInfo{
			Name:    p.Name,
			Version: p.Version,
		}

		// Get detailed info via pip show
		showOut, err := pipCommand("show", p.Name).Output()
		if err == nil {
			pkg = parseShowOutput(string(showOut), pkg)
		}

		packages = append(packages, pkg)
	}

	return packages, nil
}

func parseShowOutput(output string, pkg PackageInfo) PackageInfo {
	for _, line := range strings.Split(output, "\n") {
		parts := strings.SplitN(line, ": ", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])

		switch key {
		case "Location":
			pkg.Location = val
		case "Requires":
			if val != "" {
				pkg.Requires = strings.Split(val, ", ")
			}
		case "Required-by":
			if val != "" {
				pkg.RequiredBy = strings.Split(val, ", ")
			}
		case "Home-page":
			pkg.HomePage = val
		case "Author":
			pkg.Author = val
		case "License":
			pkg.License = val
		}
	}
	return pkg
}

// canonicalizeName applies PEP 503 normalization: lowercase the name and
// collapse any run of -, _ or . into a single dash.
func canonicalizeName(name string) string {
	lower := strings.ToLower(name)
	var b strings.Builder
	prevDash := false
	for _, r := range lower {
		if r == '-' || r == '_' || r == '.' {
			if !prevDash {
				b.WriteByte('-')
				prevDash = true
			}
			continue
		}
		b.WriteRune(r)
		prevDash = false
	}
	return b.String()
}

// correlateSetupPy attributes a found-and-analyzed setup.py to a package by
// name+layout, setting HasSetupPy (and HasCmdClass from the analysis). A
// setup.py is attributed to pkg iff its path contains pkg's canonical name AND
// its parent directory's canonical form is "<canonical>-<version>" or
// "<canonical>" (the layouts pip uses for build/download caches). A pure wheel
// install leaves no setup.py in the cache, so its package correctly stays
// HasSetupPy=false.
func correlateSetupPy(pkg PackageInfo, analyses []SetupPyAnalysis) PackageInfo {
	canon := canonicalizeName(pkg.Name)
	if canon == "" {
		return pkg
	}
	for _, an := range analyses {
		if an.Path == "" {
			continue
		}
		// The path must mention the canonical name somewhere (cheap reject).
		if !strings.Contains(canonicalizeName(an.Path), canon) {
			continue
		}
		// The setup.py's parent directory must be this package's project dir:
		// "<canonical>-<version>" or bare "<canonical>".
		parent := canonicalizeName(filepath.Base(filepath.Dir(an.Path)))
		if parent != canon && parent != canon+"-"+canonicalizeName(pkg.Version) {
			continue
		}
		pkg.HasSetupPy = true
		for _, call := range an.SuspiciousCalls {
			if strings.Contains(call, "cmdclass") {
				pkg.HasCmdClass = true
				break
			}
		}
		return pkg
	}
	return pkg
}

// findDistInfoDir locates the <name>-<version>.dist-info directory for pkg
// under location. pip writes dist-info using either the dashed or the
// underscore-joined distribution name (PEP 427), and casing can vary, so we
// match case-insensitively on the canonical name + version. Returns "" if none.
func findDistInfoDir(location string, pkg PackageInfo) string {
	canon := canonicalizeName(pkg.Name)
	entries, err := os.ReadDir(location)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		n := e.Name()
		if !strings.HasSuffix(n, ".dist-info") {
			continue
		}
		stem := strings.TrimSuffix(n, ".dist-info")
		// stem is "<distname>-<version>"; split on the last dash.
		idx := strings.LastIndex(stem, "-")
		if idx < 0 {
			continue
		}
		distName, ver := stem[:idx], stem[idx+1:]
		if ver != pkg.Version {
			continue
		}
		if canonicalizeName(distName) == canon {
			return filepath.Join(location, n)
		}
	}
	return ""
}

// populateDiskMarkers fills InstallType and Installer from on-disk install
// markers under pkg.Location. All reads are defensive: missing files are normal
// and leave the corresponding field unset (never error the attestation).
//
// InstallType priority:
//  1. <canonical>.egg-link or <canonical>*.egg-info under Location ⇒ "editable".
//  2. <dist-info>/direct_url.json archive url ending .whl ⇒ "wheel";
//     ending .tar.gz/.zip ⇒ "sdist".
//  3. Build-evidence fallback: HasSetupPy==true ⇒ "sdist" (pip ran a setup.py);
//     else "wheel" (a prebuilt wheel was dropped, no build step).
//
// Installer is read verbatim from <dist-info>/INSTALLER (one token).
func populateDiskMarkers(pkg PackageInfo) PackageInfo {
	if pkg.Location == "" {
		return pkg
	}
	canon := canonicalizeName(pkg.Name)

	// (a) Editable markers take precedence.
	if hasEditableMarker(pkg.Location, canon) {
		pkg.InstallType = "editable"
	}

	distInfo := findDistInfoDir(pkg.Location, pkg)
	if distInfo != "" {
		// Installer token (e.g. "pip").
		if data, err := os.ReadFile(filepath.Join(distInfo, "INSTALLER")); err == nil { //nolint:gosec
			pkg.Installer = strings.TrimSpace(string(data))
		}
		// (b) direct_url.json archive url, only if not already editable.
		if pkg.InstallType == "" {
			pkg.InstallType = installTypeFromDirectURL(filepath.Join(distInfo, "direct_url.json"))
		}
	}

	// (c) Build-evidence fallback.
	if pkg.InstallType == "" {
		if pkg.HasSetupPy {
			pkg.InstallType = "sdist"
		} else {
			pkg.InstallType = "wheel"
		}
	}

	return pkg
}

// hasEditableMarker reports whether an editable-install marker for canon exists
// directly under location: a "<canonical>.egg-link" file or a directory whose
// canonical name starts with canon and ends in ".egg-info".
func hasEditableMarker(location, canon string) bool {
	entries, err := os.ReadDir(location)
	if err != nil {
		return false
	}
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() && canonicalizeName(strings.TrimSuffix(name, ".egg-link")) == canon &&
			strings.HasSuffix(name, ".egg-link") {
			return true
		}
		if e.IsDir() && strings.HasSuffix(name, ".egg-info") {
			stem := canonicalizeName(strings.TrimSuffix(name, ".egg-info"))
			// stem may be "<canonical>" or "<canonical>-<version>".
			if stem == canon || strings.HasPrefix(stem, canon+"-") {
				return true
			}
		}
	}
	return false
}

// installTypeFromDirectURL reads a PEP 610 direct_url.json and classifies the
// archive by its url suffix. Returns "wheel" (.whl), "sdist" (.tar.gz/.zip), or
// "" when the file is absent/unreadable or carries no recognizable archive url.
func installTypeFromDirectURL(path string) string {
	data, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return ""
	}
	var du struct {
		URL         string `json:"url"`
		ArchiveInfo struct {
			URL string `json:"url"`
		} `json:"archive_info"`
	}
	if err := json.Unmarshal(data, &du); err != nil {
		return ""
	}
	url := du.URL
	if du.ArchiveInfo.URL != "" {
		url = du.ArchiveInfo.URL
	}
	url = strings.ToLower(url)
	switch {
	case strings.HasSuffix(url, ".whl"):
		return "wheel"
	case strings.HasSuffix(url, ".tar.gz"), strings.HasSuffix(url, ".tgz"), strings.HasSuffix(url, ".zip"):
		return "sdist"
	default:
		return ""
	}
}

// findAndAnalyzeSetupPy walks the working directory looking for setup.py
// files and performs basic static analysis on them.
func findAndAnalyzeSetupPy(workDir string) []SetupPyAnalysis {
	var analyses []SetupPyAnalysis

	// Search common locations for setup.py
	searchDirs := []string{
		workDir,
		"/tmp/pip-download",
		"/tmp/pip-install",
		"/tmp/pip-build",
	}

	for _, dir := range searchDirs {
		_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return nil //nolint:nilerr // skip unreadable entries, keep walking
			}
			if info.Name() == "setup.py" {
				analysis := analyzeSetupPy(path)
				if analysis != nil {
					analyses = append(analyses, *analysis)
				}
			}
			return nil
		})
	}

	return analyses
}

func analyzeSetupPy(path string) *SetupPyAnalysis {
	content, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil
	}

	analysis := &SetupPyAnalysis{Path: path}
	src := string(content)

	// Check for suspicious function calls
	suspiciousCalls := []string{"exec(", "eval(", "compile(", "subprocess.", "os.system(", "os.popen("}
	for _, call := range suspiciousCalls {
		if strings.Contains(src, call) {
			analysis.SuspiciousCalls = append(analysis.SuspiciousCalls, call)
		}
	}

	// Check for network imports
	networkImports := []string{"urllib", "requests", "httplib", "http.client", "socket", "aiohttp"}
	for _, imp := range networkImports {
		if strings.Contains(src, imp) {
			analysis.NetworkImports = append(analysis.NetworkImports, imp)
		}
	}

	// Check for encoded payloads
	if strings.Contains(src, "base64") || strings.Contains(src, "\\x") {
		analysis.EncodedPayloads = true
	}

	// Check for sensitive file operations
	sensitivePaths := []string{".ssh/", ".aws/", ".gnupg/", ".kube/", "/etc/shadow", "/etc/passwd"}
	for _, sp := range sensitivePaths {
		if strings.Contains(src, sp) {
			analysis.FileOperations = append(analysis.FileOperations, sp)
		}
	}

	// Check for cmdclass
	if strings.Contains(src, "cmdclass") {
		analysis.SuspiciousCalls = append(analysis.SuspiciousCalls, "cmdclass{}")
	}

	return analysis
}

// analyzePickleFile disassembles a pickle file using Python's pickletools
// to identify dangerous opcodes WITHOUT executing the pickle.
//
// Dangerous opcodes:
//
//	REDUCE  — calls a callable (e.g., os.system)
//	GLOBAL  — imports a module by name (e.g., "os" "system")
//	INST    — creates an instance of a class
//	STACK_GLOBAL — Python 3 version of GLOBAL
//
// Safe pickles (numpy arrays, pandas DataFrames) only use data opcodes
// like BINPUT, BINGET, FRAME, SHORT_BINUNICODE, etc.
func analyzePickleFile(path string, size int64) PickleAnalysis {
	pa := PickleAnalysis{
		Path: path,
		Size: size,
	}

	// Use pickletools.dis() to get the opcode listing
	// This is SAFE — pickletools reads the format without executing
	script := `
import pickletools, sys, json
try:
    with open(sys.argv[1], 'rb') as f:
        ops = []
        globals_found = []
        for opcode, arg, pos in pickletools.genops(f):
            ops.append(opcode.name)
            if opcode.name in ('GLOBAL', 'INST', 'STACK_GLOBAL') and arg:
                globals_found.append(str(arg))
        result = {
            'ops': list(set(ops)),
            'globals': globals_found,
            'has_reduce': 'REDUCE' in ops,
            'has_global': 'GLOBAL' in ops or 'STACK_GLOBAL' in ops,
            'has_inst': 'INST' in ops,
        }
        print(json.dumps(result))
except Exception as e:
    print(json.dumps({'error': str(e)}))
`
	out, err := exec.Command("python3", "-c", script, path).Output() //nolint:gosec
	if err != nil {
		pa.Error = fmt.Sprintf("pickletools failed: %v", err)
		return pa
	}

	var result struct {
		Ops       []string `json:"ops"`
		Globals   []string `json:"globals"`
		HasReduce bool     `json:"has_reduce"`
		HasGlobal bool     `json:"has_global"`
		HasInst   bool     `json:"has_inst"`
		Error     string   `json:"error"`
	}

	if err := json.Unmarshal(out, &result); err != nil {
		pa.Error = fmt.Sprintf("parse error: %v", err)
		return pa
	}

	if result.Error != "" {
		pa.Error = result.Error
		return pa
	}

	pa.HasReduce = result.HasReduce
	pa.HasGlobal = result.HasGlobal
	pa.HasInst = result.HasInst
	pa.HasStack = result.HasGlobal // STACK_GLOBAL counted as global
	pa.GlobalRefs = result.Globals
	pa.IsSafe = !result.HasReduce && !result.HasGlobal && !result.HasInst

	// Collect dangerous ops
	dangerous := []string{}
	if result.HasReduce {
		dangerous = append(dangerous, "REDUCE")
	}
	if result.HasGlobal {
		dangerous = append(dangerous, "GLOBAL/STACK_GLOBAL")
	}
	if result.HasInst {
		dangerous = append(dangerous, "INST")
	}
	pa.DangerousOps = dangerous

	return pa
}

func runQuiet(name string, args ...string) string {
	out, err := exec.Command(name, args...).Output() //nolint:gosec
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

// getSitePackagesDir returns the site-packages directory for the current Python.
func getSitePackagesDir() string {
	out, err := exec.Command("python3", "-c", "import site; print(site.getsitepackages()[0])").Output() //nolint:gosec
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// analyzeInstalledFiles walks site-packages and performs static analysis on
// installed .py files, looking for suspicious patterns.
func analyzeInstalledFiles() *InstalledFileAnalysis {
	siteDir := getSitePackagesDir()
	if siteDir == "" {
		return nil
	}

	analysis := &InstalledFileAnalysis{}

	suspiciousPatterns := []string{"sys.meta_path", "atexit.register", "codecs.register"}
	subprocessPatterns := []string{"subprocess.", "os.system(", "os.popen("}
	networkPatterns := []string{"socket.", "urllib.", "requests."}

	pickleExts := map[string]bool{".pkl": true, ".pickle": true, ".pt": true}

	_ = filepath.Walk(siteDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil //nolint:nilerr // skip unreadable entries, keep walking
		}

		name := info.Name()
		ext := filepath.Ext(name)

		// Count .py files
		if ext == ".py" {
			analysis.TotalPyFiles++
		}

		// Check for pickle files
		if pickleExts[ext] {
			analysis.PickleFiles = append(analysis.PickleFiles, path)
			// Analyze pickle contents (limit to first 50 to avoid slowdown)
			if len(analysis.PickleAnalysis) < 50 {
				pa := analyzePickleFile(path, info.Size())
				analysis.PickleAnalysis = append(analysis.PickleAnalysis, pa)
			}
			return nil
		}

		// Check for .pth files
		if ext == ".pth" {
			analysis.PthFiles = append(analysis.PthFiles, path)
			return nil
		}

		// Deep scan __init__.py files
		if name == "__init__.py" {
			scanInitFile(path, suspiciousPatterns, subprocessPatterns, networkPatterns, analysis)
		}

		return nil
	})

	return analysis
}

// maxInitLine bounds one line of an __init__.py. Generated and vendored
// modules carry lines far past bufio's 64 KiB default; a longer one stops
// the scan, and scanInitFile records that rather than reporting a clean file.
const maxInitLine = 16 << 20

// scanInitFile reads an __init__.py and checks for suspicious patterns.
func scanInitFile(path string, suspiciousPatterns, subprocessPatterns, networkPatterns []string, analysis *InstalledFileAnalysis) {
	f, err := os.Open(path) //nolint:gosec
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), maxInitLine)
	for scanner.Scan() {
		line := scanner.Text()

		for _, pat := range suspiciousPatterns {
			if strings.Contains(line, pat) {
				analysis.SuspiciousImports = append(analysis.SuspiciousImports, fmt.Sprintf("%s: %s", path, pat))
			}
		}
		for _, pat := range subprocessPatterns {
			if strings.Contains(line, pat) {
				analysis.SubprocessInInit = append(analysis.SubprocessInInit, fmt.Sprintf("%s: %s", path, pat))
			}
		}
		for _, pat := range networkPatterns {
			if strings.Contains(line, pat) {
				analysis.NetworkInInit = append(analysis.NetworkInInit, fmt.Sprintf("%s: %s", path, pat))
			}
		}
	}
	if err := scanner.Err(); err != nil {
		analysis.SuspiciousImports = append(analysis.SuspiciousImports, fmt.Sprintf("%s: not fully scanned: %v", path, err))
	}
}

// findAndAnalyzePyproject searches pip build/download directories for
// pyproject.toml files and extracts build-system configuration.
func findAndAnalyzePyproject() []PyprojectAnalysis {
	var analyses []PyprojectAnalysis

	searchDirs := []string{
		"/tmp/pip-download",
		"/tmp/pip-build",
	}

	knownBackends := map[string]bool{
		"setuptools.build_meta":   true,
		"flit_core.buildapi":      true,
		"hatchling.build":         true,
		"pdm.backend":             true,
		"maturin":                 true,
		"poetry.core.masonry.api": true,
	}

	for _, dir := range searchDirs {
		_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil //nolint:nilerr // skip unreadable entries, keep walking
			}
			if info.Name() == "pyproject.toml" {
				if pa := parsePyprojectTOML(path, knownBackends); pa != nil {
					analyses = append(analyses, *pa)
				}
			}
			return nil
		})
	}

	return analyses
}

// parsePyprojectTOML does a simple line-based parse of pyproject.toml to
// extract [build-system] fields. We avoid pulling in a full TOML parser
// to keep dependencies minimal.
//
//nolint:gocognit // line-based parser with inline section/field handling
func parsePyprojectTOML(path string, knownBackends map[string]bool) *PyprojectAnalysis {
	content, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		return nil
	}

	analysis := &PyprojectAnalysis{}
	src := string(content)
	lines := strings.Split(src, "\n")

	inBuildSystem := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)

		// Track which TOML section we're in
		if strings.HasPrefix(trimmed, "[") {
			inBuildSystem = trimmed == "[build-system]"
			continue
		}

		if !inBuildSystem {
			continue
		}

		if strings.HasPrefix(trimmed, "build-backend") {
			// Extract value: build-backend = "setuptools.build_meta"
			parts := strings.SplitN(trimmed, "=", 2)
			if len(parts) == 2 {
				val := strings.TrimSpace(parts[1])
				val = strings.Trim(val, "\"'")
				analysis.BuildBackend = val
				if !knownBackends[val] {
					analysis.IsCustomBackend = true
				}
			}
		}

		if strings.HasPrefix(trimmed, "requires") {
			// Simple extraction of requires = ["foo", "bar"]
			parts := strings.SplitN(trimmed, "=", 2)
			if len(parts) == 2 {
				val := strings.TrimSpace(parts[1])
				val = strings.Trim(val, "[]")
				for _, req := range strings.Split(val, ",") {
					req = strings.TrimSpace(req)
					req = strings.Trim(req, "\"'")
					if req != "" {
						analysis.BuildRequires = append(analysis.BuildRequires, req)
					}
				}
			}
		}
	}

	// Only return if we found build-system info
	if analysis.BuildBackend == "" && len(analysis.BuildRequires) == 0 {
		return nil
	}

	return analysis
}

// checkPEP740Attestations checks PyPI for PEP 740 provenance attestations
// for each installed package. Uses a 2s timeout per request and never fails
// the overall attestation if a check errors.
//
//nolint:gocognit,gocyclo,funlen // sequential HTTP + JSON pipeline with per-stage skip handling
func checkPEP740Attestations(packages []PackageInfo) []PEP740Status {
	client := &http.Client{
		Timeout: 5 * time.Second,
	}

	statuses := make([]PEP740Status, 0, len(packages))

	for _, pkg := range packages {
		if pkg.Name == "pip" || pkg.Name == "setuptools" || pkg.Name == "wheel" {
			continue
		}

		status := PEP740Status{
			Package: pkg.Name,
			Version: pkg.Version,
		}

		// The PyPI integrity API needs the exact filename to fetch provenance.
		// Fetch the simple JSON API first to discover wheel/sdist filenames.
		simpleURL := fmt.Sprintf("https://pypi.org/pypi/%s/%s/json", pkg.Name, pkg.Version)
		resp, err := client.Get(simpleURL) //nolint:gosec,noctx
		if err != nil {
			statuses = append(statuses, status)
			continue
		}

		var pypiData struct {
			URLs []struct {
				Filename    string `json:"filename"`
				PackageType string `json:"packagetype"`
				Digests     struct {
					SHA256 string `json:"sha256"`
				} `json:"digests"`
			} `json:"urls"`
		}

		if err := json.NewDecoder(resp.Body).Decode(&pypiData); err != nil {
			resp.Body.Close() //nolint:errcheck
			statuses = append(statuses, status)
			continue
		}
		resp.Body.Close() //nolint:errcheck

		// Find the wheel file (preferred) or sdist
		var filename string
		for _, u := range pypiData.URLs {
			if u.PackageType == "bdist_wheel" {
				filename = u.Filename
				break
			}
		}
		if filename == "" && len(pypiData.URLs) > 0 {
			filename = pypiData.URLs[0].Filename
		}
		if filename == "" {
			statuses = append(statuses, status)
			continue
		}

		// Now fetch the provenance for this specific file
		provenanceURL := fmt.Sprintf("https://pypi.org/integrity/%s/%s/%s/provenance",
			pkg.Name, pkg.Version, filename)
		resp, err = client.Get(provenanceURL) //nolint:gosec,noctx
		if err != nil {
			statuses = append(statuses, status)
			continue
		}

		if resp.StatusCode != http.StatusOK {
			resp.Body.Close() //nolint:errcheck
			statuses = append(statuses, status)
			continue
		}

		var provenance struct {
			AttestationBundles []struct {
				Publisher struct {
					Kind        string `json:"kind"`
					Repository  string `json:"repository"`
					Workflow    string `json:"workflow"`
					Environment string `json:"environment"`
				} `json:"publisher"`
				Attestations []struct {
					Envelope struct {
						Statement string `json:"statement"`
					} `json:"envelope"`
				} `json:"attestations"`
			} `json:"attestation_bundles"`
		}

		if err := json.NewDecoder(resp.Body).Decode(&provenance); err != nil {
			resp.Body.Close() //nolint:errcheck
			statuses = append(statuses, status)
			continue
		}
		resp.Body.Close() //nolint:errcheck

		if len(provenance.AttestationBundles) > 0 {
			bundle := provenance.AttestationBundles[0]
			status.HasAttestation = true
			status.AttestationURL = provenanceURL
			status.PublisherKind = bundle.Publisher.Kind
			status.Repository = bundle.Publisher.Repository
			status.Workflow = bundle.Publisher.Workflow
			status.Environment = bundle.Publisher.Environment

			// Build full signer identity URL
			if bundle.Publisher.Repository != "" && bundle.Publisher.Workflow != "" {
				status.SignerIdentity = fmt.Sprintf("https://github.com/%s/.github/workflows/%s",
					bundle.Publisher.Repository, bundle.Publisher.Workflow)
			}
		}

		statuses = append(statuses, status)
	}

	return statuses
}
