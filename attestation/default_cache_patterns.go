// Copyright 2026 The Rookery Contributors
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

package attestation

import "os"

// DefaultCachePatterns returns the well-known glob patterns that
// identify build-internal cache + temp storage across common
// languages and tools. Files matching these patterns get classified
// as cache/temp artifacts (semantically build-internal storage that
// may persist between builds but is NOT a user-facing product).
//
// Patterns use shell-style globs:
//   - matches any sequence except /
//     ** matches any sequence including /
//     ?  matches a single character
//
// Operators can:
//   - ADD entries via CILOCK_CACHE_ADD_PATTERN env / --cache-add-pattern
//   - REMOVE entries (treat as products instead) via
//     CILOCK_CACHE_ALLOW_PATTERN / --cache-allow-pattern
//   - DISABLE the defaults entirely via
//     CILOCK_CACHE_DISABLE_DEFAULTS / --cache-disable-defaults
//
// Source-of-truth list is here in code rather than a config file so
// the attestation framework remains self-contained and the defaults
// ship signed alongside the binary.
//
// Path-only classification — no per-process metadata, no MIME-type
// inspection. Glob matching is intentionally cheap so this runs
// on every product candidate during attestation finalization.
func DefaultCachePatterns() map[string]struct{} {
	out := map[string]struct{}{
		// ─── Generic OS cache roots ───
		// (The generic TEMP roots live in TempRootCachePatterns and are
		// merged in below; they are the only patterns the wrapped
		// command's own workdir is exempt from.)
		"/proc/**":             {}, // kernel procfs: runtime state, never a build material
		"/sys/**":              {}, // kernel sysfs: runtime state, never a build material
		"**/.cache/**":         {}, // XDG cache spec (~/.cache, project-local .cache)
		"**/Library/Caches/**": {}, // macOS user caches
		"**/AppData/Local/Microsoft/Windows/INetCache/**": {}, // IE/Edge

		// ─── Go ───
		"**/go-build*/**":    {}, // GOCACHE (default ~/.cache/go-build; also /tmp/go-build*)
		"**/go/pkg/mod/**":   {}, // module cache: download cache AND extracted module source ($GOMODCACHE/<mod>@<ver>/…)
		"**/go/pkg/sumdb/**": {}, // checksum database cache
		// Telemetry counters (os.UserConfigDir()/go/telemetry): every go
		// command rewrites them through a shared mapping. Not inputs, and
		// recorded or not by which go process opened one last (#15568).
		"**/.config/go/telemetry/**": {},

		// ─── Python ───
		"**/__pycache__/**":   {},
		"**/*.pyc":            {},
		"**/*.pyo":            {},
		"**/.pytest_cache/**": {},
		"**/.mypy_cache/**":   {},
		"**/.ruff_cache/**":   {},
		"**/.tox/**":          {},
		"**/.coverage":        {},
		"**/.coverage.*":      {},
		"**/htmlcov/**":       {},
		"**/.pip/cache/**":    {},
		"**/pip/cache/**":     {}, // $PIP_CACHE_DIR override locations

		// ─── Node.js / JavaScript ecosystem ───
		"**/node_modules/.cache/**": {},
		"**/.next/cache/**":         {}, // Next.js
		"**/.nuxt/cache/**":         {}, // Nuxt
		"**/.svelte-kit/**":         {},
		"**/.turbo/**":              {}, // Turborepo
		"**/.parcel-cache/**":       {},
		"**/.npm/_cacache/**":       {},
		"**/.yarn/cache/**":         {},
		"**/.yarn/install-state.gz": {},
		"**/.pnpm-store/**":         {},
		"**/.vite/**":               {},

		// ─── Rust / Cargo ───
		// target/debug/<binary> (no extension, in the debug/ root) is the
		// user-facing OUTPUT for `cargo build`. Treat target/debug/{deps,
		// build, .fingerprint, incremental} as cache; let the actual
		// binary in target/debug/ fall through to product classification.
		"**/target/debug/deps/**":           {}, // intermediate .rlib + .o
		"**/target/debug/build/**":          {}, // build-script artifacts
		"**/target/debug/.fingerprint/**":   {}, // cargo's fingerprint markers
		"**/target/debug/incremental/**":    {}, // incremental compile state
		"**/target/release/deps/**":         {},
		"**/target/release/build/**":        {},
		"**/target/release/.fingerprint/**": {},
		"**/target/release/incremental/**":  {},
		"**/target/.rustc_info.json":        {}, // cargo's rustc-version cache
		"**/target/CACHEDIR.TAG":            {}, // cargo's cache marker
		"**/.cargo/registry/cache/**":       {},
		"**/.cargo/registry/src/**":         {},
		"**/.cargo/git/checkouts/**":        {},

		// ─── Java / Maven / Gradle ───
		// .m2/repository is INPUTS not cache — Maven local repo is a
		// dependency source; we deliberately don't classify it here.
		"**/.gradle/caches/**":          {},
		"**/.gradle/daemon/**":          {},
		"**/.gradle/native/**":          {},
		"**/build/tmp/**":               {}, // Gradle build temp
		"**/.idea/caches/**":            {}, // IntelliJ caches
		"**/.idea/shelf/**":             {},
		"**/.idea/usage.statistics.xml": {},

		// ─── C / C++ / Make / CMake / ccache ───
		"**/.ccache/**":       {},
		"**/ccache/**":        {},
		"**/CMakeFiles/**":    {},
		"**/CMakeCache.txt":   {},
		"**/cmake-build-*/**": {},
		"**/.deps/**":         {}, // automake dependency tracking

		// ─── Kbuild (Linux kernel build) ───
		// .cmd files are Kbuild's per-object dependency tracking
		// (one per .o); a defconfig produces ~25,000 of them, all
		// write-once-never-read in a clean build. Currently the
		// dominant source of misclassified "products" — without
		// this rule defconfig reports ~5,700 products, of which
		// ~5,000+ are these .cmd files.
		"**/.*.cmd":      {}, // .foo.o.cmd, .built-in.a.cmd, .modules.order.cmd, ...
		"**/.tmp_*/**":   {}, // Kbuild per-link-stage temp dirs (modpost, vmlinux.tmp)
		"**/.tmp_*.[oa]": {}, // Kbuild temp .o / .a (e.g. .tmp_kallsyms1.o)
		"**/.*.d":        {}, // gcc -MD per-file dependency files (raw form)
		"**/.config.old": {}, // Kbuild's previous-config backup

		// ─── Container / Docker / Bazel ───
		"**/.docker/buildx/cache/**": {},
		"**/bazel-out/**":            {},
		"**/bazel-bin/**":            {},
		"**/bazel-testlogs/**":       {},

		// ─── Git working state (not source) ───
		"**/.git/index":               {},
		"**/.git/HEAD.lock":           {},
		"**/.git/objects/pack/.tmp-*": {},

		// ─── Editor / IDE volatile state ───
		"**/.vscode/.ropeproject/**": {},
		"**/.history/**":             {},
		"**/.swp":                    {}, // vim swap
		"**/*.swp":                   {},

		// ─── Misc lock + state files ───
		"**/*.lock-info": {},
		"**/.DS_Store":   {}, // macOS finder metadata
	}
	for p := range TempRootCachePatterns() {
		out[p] = struct{}{}
	}
	return out
}

// TempRootCachePatterns is the subset of DefaultCachePatterns that
// names a generic OS temp root rather than a tool's cache layout.
// They are a different kind of claim: "/tmp/**" says nothing about
// what a file IS, only where it sits, and a build that runs FROM a
// mktemp -d checkout (or from macOS $TMPDIR, or a CI runner that
// clones into /tmp) sits there too. ResolveCachePatternSet keeps
// these in their own class so the matcher can suspend them for the
// wrapped command's own workdir subtree; the tool-cache patterns
// (**/__pycache__/**, **/go-build*/**, ...) still apply inside it.
//
// Measured 2026-10-13: a traced c-make build in /var/tmp/... signed
// with 0 products / 77 materials against 302 / 681 for the same
// build under /home, with nothing warning.
func TempRootCachePatterns() map[string]struct{} {
	return map[string]struct{}{
		"/tmp/**":                  {}, // Linux/BSD scratch
		"/var/tmp/**":              {}, // Linux long-lived temp
		"/var/folders/**":          {}, // macOS TMPDIR root (per-user)
		"**/AppData/Local/Temp/**": {}, // Windows TEMP
	}
}

// SystemCachePathsFromEnv probes the runtime environment for
// cache + temp paths set via environment variable. Each found
// variable contributes a glob matching its value's entire subtree.
// Returns paths as glob patterns; merge into the configured cache
// pattern set.
//
// Why query the environment:
//
//	The hardcoded defaults catch common LOCATIONS (~/.cache/...,
//	/tmp/...), but operators routinely point their toolchains at
//	custom roots via env vars — e.g., GOCACHE=/mnt/fast/go-build on
//	build farms, CARGO_HOME on shared NFS, PIP_CACHE_DIR for
//	container builds. Without env-driven discovery a build that
//	moves its cache to /opt/build/cache would have those entries
//	show up as products. This function closes that gap.
//
// Returns absolute-path globs (one /** per env entry). Skips vars
// that are unset, empty, or "/" (which would match everything).
//
// Coverage rationale: include only env vars whose semantics are
// unambiguously "cache" or "temp" — not e.g. GOPATH (source root,
// not cache) or M2_HOME (Maven install location, not cache).
func SystemCachePathsFromEnv() []string {
	return systemCachePathsFromEnv(func(bool) bool { return true })
}

// systemTempRootPathsFromEnv returns only the env-derived patterns
// that name a generic temp root (TMPDIR, TMP, TEMP). On macOS $TMPDIR
// is /var/folders/.../T, so a t.TempDir()-style workdir is covered by
// this pattern as well as the hardcoded /var/folders/** default; both
// belong to the temp-root class. See TempRootCachePatterns.
func systemTempRootPathsFromEnv() []string {
	return systemCachePathsFromEnv(func(tempRoot bool) bool { return tempRoot })
}

// systemToolCachePathsFromEnv returns the env-derived patterns that
// name a tool cache (GOCACHE, PIP_CACHE_DIR, ...): unconditional cache.
func systemToolCachePathsFromEnv() []string {
	return systemCachePathsFromEnv(func(tempRoot bool) bool { return !tempRoot })
}

//nolint:funlen // explicit enumeration is the entire point
func systemCachePathsFromEnv(keep func(tempRoot bool) bool) []string {
	type envEntry struct {
		key      string
		suffix   string // appended after env value (e.g., "/cache/**" for sub-cache)
		tempRoot bool   // generic temp root: suspended inside the wrapped command's workdir
	}
	// suffixWholeTree marks an env var whose ENTIRE directory is cache, as
	// opposed to the entries below that point at one cache subdirectory of an
	// otherwise-meaningful root (e.g. CARGO_HOME "/registry/cache/**").
	const suffixWholeTree = "/**"
	const cargoTargetDir = "CARGO_TARGET_DIR"
	entries := []envEntry{
		// ─── Generic POSIX / XDG ───
		{"XDG_CACHE_HOME", suffixWholeTree, false},
		{"XDG_RUNTIME_DIR", suffixWholeTree, false},
		{"TMPDIR", suffixWholeTree, true},
		{"TMP", suffixWholeTree, true}, // Windows
		{"TEMP", suffixWholeTree, true},

		// ─── Go ───
		{"GOCACHE", suffixWholeTree, false},
		{"GOMODCACHE", suffixWholeTree, false}, // whole module cache is build-internal: download cache + extracted source
		{"GOTMPDIR", suffixWholeTree, false},
		{"XDG_CONFIG_HOME", "/go/telemetry/**", false}, // os.UserConfigDir() when set

		// ─── Rust / Cargo ───
		{"CARGO_HOME", "/registry/cache/**", false},
		{"CARGO_HOME", "/registry/src/**", false},
		// CARGO_TARGET_DIR moves the whole target directory, and the binaries
		// cargo ships live in it (<dir>/<profile>/<name>, or under a target
		// triple). Only cargo's own state there is cache, as for an in-tree
		// target/ above: the whole tree dropped every shipped binary of
		// `CARGO_TARGET_DIR=/x cargo build --release` (north star #18055).
		{cargoTargetDir, "/*/deps/**", false},
		{cargoTargetDir, "/*/build/**", false},
		{cargoTargetDir, "/*/.fingerprint/**", false},
		{cargoTargetDir, "/*/incremental/**", false},
		{cargoTargetDir, "/*/*/deps/**", false},
		{cargoTargetDir, "/*/*/build/**", false},
		{cargoTargetDir, "/*/*/.fingerprint/**", false},
		{cargoTargetDir, "/*/*/incremental/**", false},
		{cargoTargetDir, "/.rustc_info.json", false},
		{cargoTargetDir, "/CACHEDIR.TAG", false},

		// ─── Python ───
		{"PIP_CACHE_DIR", suffixWholeTree, false},
		{"PYTHONPYCACHEPREFIX", suffixWholeTree, false},
		{"POETRY_CACHE_DIR", suffixWholeTree, false},

		// ─── Node.js ecosystem ───
		{"NPM_CONFIG_CACHE", suffixWholeTree, false},
		{"YARN_CACHE_FOLDER", suffixWholeTree, false},
		{"PNPM_HOME", "/store/**", false},
		{"BUN_INSTALL_CACHE_DIR", suffixWholeTree, false},

		// ─── Java / Gradle ───
		{"GRADLE_USER_HOME", "/caches/**", false},
		{"GRADLE_USER_HOME", "/daemon/**", false},

		// ─── C / C++ ───
		{"CCACHE_DIR", suffixWholeTree, false},
		{"SCCACHE_DIR", suffixWholeTree, false},

		// ─── Container / image build ───
		{"DOCKER_BUILDKIT_CACHE_DIR", suffixWholeTree, false},
		{"BUILDAH_CACHE_DIR", suffixWholeTree, false},

		// ─── Ruby ───
		{"BUNDLE_CACHE_PATH", suffixWholeTree, false},
		{"GEM_HOME", "/cache/**", false},
	}
	seen := make(map[string]bool, len(entries))
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if !keep(e.tempRoot) {
			continue
		}
		v := getEnvForCachePath(e.key)
		if v == "" || v == "/" {
			continue
		}
		// Strip trailing slash so we don't end up with "//**".
		for len(v) > 1 && v[len(v)-1] == '/' {
			v = v[:len(v)-1]
		}
		pattern := v + e.suffix
		if seen[pattern] {
			continue
		}
		seen[pattern] = true
		out = append(out, pattern)
	}
	return out
}

// getEnvForCachePath reads an env var. Indirected through a package
// var so tests can stub it without monkey-patching os.Getenv.
//
//nolint:gochecknoglobals // intentional indirection for test stubbing
var getEnvForCachePath = os.Getenv
