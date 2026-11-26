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

package nix

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Trust is the Nix configuration the attestor read, as written. It does not say
// what the effective settings are: what a daemon uses depends on how it was
// started, how Nix layers and merges files, and its version, none of which a
// client can see. Each input is recorded with its own trust-relevant lines, in
// order, and a policy reads them. URLs in the lines have had their userinfo and
// query removed (see Redactions).
type Trust struct {
	// Sources are the system file, the user files, every file one of them includes, and NIX_CONFIG as a
	// pseudo-source, in the order they are applied (later overrides earlier).
	Sources []ConfFile `json:"sources"`
	// Lines are the trust-relevant lines of every source in the order Nix applied them: an included file's lines
	// are where the include is, so the last line for a key is the last one applied.
	Lines []ConfLine `json:"lines,omitempty"`
	// Redirects are the variables that change which configuration is read, and whether each is set.
	Redirects []Redirect `json:"redirects"`
	// Redactions say what was removed from URLs before they were recorded.
	Redactions []string `json:"redactions,omitempty"`

	// storeSel is the effective store selector as written, before its URL was cleaned, after configuration
	// precedence (the last assignment wins, extra- appends). It decides whether the queried store is this
	// host's, and is not recorded.
	storeSel string
	// storeSet is true when some input assigned the store setting, even to nothing: it then replaces what
	// NIX_REMOTE says, which is only the setting's default.
	storeSet bool
	// complete is true when every configuration input Nix would read was read in full. When it is not, the
	// effective settings, the store selector included, cannot be known.
	complete bool
}

// ConfFile is one configuration input: a file, or NIX_CONFIG.
type ConfFile struct {
	// Path is the file, or "NIX_CONFIG".
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	// Scope is system, user or env.
	Scope string `json:"scope"`
	// Size is the number of bytes read.
	Size int64 `json:"size"`
}

// ConfLine is one trust-relevant assignment as written: the key with any extra- prefix, and its value with
// credentials removed. An empty value (a key assigned nothing) is a line, not an absent one.
type ConfLine struct {
	// Source is the index into Sources of the input the line was written in.
	Source int    `json:"source"`
	Name   string `json:"name"`
	Value  string `json:"value"`
}

// Redirect is a variable that changes which configuration Nix reads, and whether it is set. NIX_CONFIG's text is
// its own source, so only its presence is recorded here.
type Redirect struct {
	Var   string `json:"var"`
	Set   bool   `json:"set"`
	Value string `json:"value,omitempty"`
}

const (
	maxConfBytes   = 1 << 20
	maxConfInclude = 8
	// maxConfIncludes and maxConfTotalBytes bound the whole read: every include directive followed, and every byte
	// of every file, so a small file that includes a large one many times cannot exhaust a runner.
	maxConfIncludes   = 64
	maxConfTotalBytes = 4 << 20
)

// envConfig is NIX_CONFIG: the variable, and the name of its pseudo-source.
const envConfig = "NIX_CONFIG"

// storeKey is the setting that selects the Nix store.
const storeKey = "store"

// trustKeys are the settings whose lines the attestor records. plugin-files loads code into Nix.
var trustKeys = map[string]bool{
	"substituters": true, "trusted-substituters": true, "trusted-public-keys": true, //nolint:misspell // Nix's own word
	"require-sigs": true, "trusted-users": true, storeKey: true, "plugin-files": true,
}

// urlKeys are the settings whose values are URLs, which can carry a password or a token.
var urlKeys = map[string]bool{"substituters": true, "trusted-substituters": true, storeKey: true} //nolint:misspell // Nix's own word

// isTrustKey is true for a trust key and for its "extra-" form.
func isTrustKey(name string) bool {
	return trustKeys[strings.TrimPrefix(name, "extra-")]
}

// confReader reads configuration inputs in Nix's order and keeps each one's
// trust-relevant lines. It also follows the store selector with the precedence
// Nix applies (the last assignment wins, extra- appends), because that one
// value decides whether a query may be made.
type confReader struct {
	// wd is the step's working directory. A relative path in the configuration, NIX_CONF_DIR and
	// NIX_USER_CONF_FILES included, means a path in it, whatever directory cilock was started from.
	wd    string
	files []ConfFile
	// lines are the trust-relevant lines of every input in the order they were applied.
	lines []ConfLine
	gaps  []string
	// scope stamps the inputs read from now on: system, user or env.
	scope string
	// complete turns false when an input that should have been read could not be.
	complete bool
	// redactions are what was removed from URLs, as "<key>: <what>".
	redactions map[string]bool
	storeSel   string
	storeSet   bool
	// includes and total count, across the whole read, the include directives followed and the bytes read.
	includes, total int
	// spent is set when the byte budget ran out: no further file is opened.
	spent bool
}

func newConfReader() *confReader {
	return &confReader{scope: "system", complete: true, redactions: map[string]bool{}}
}

// fail records that an input could not be read as Nix would, and why.
func (c *confReader) fail(format string, args ...any) {
	c.gaps = append(c.gaps, "nix.conf: "+fmt.Sprintf(format, args...))
	c.complete = false
}

// clean removes userinfo and query from a URL-valued setting before it is kept anywhere.
func (c *confReader) clean(name, val string) string {
	base := strings.TrimPrefix(name, "extra-")
	if !urlKeys[base] {
		return val
	}
	out, removed := redactURLList(val)
	for _, w := range removed {
		c.redactions[base+": "+w] = true
	}
	return out
}

// applyStoreSel folds one store assignment into the effective selector.
func (c *confReader) applyStoreSel(extra bool, val string) {
	if extra {
		// store is a scalar setting; Nix has no extra-store and refuses the line.
		c.fail("extra-store is not a setting Nix accepts: store is a single value and cannot be appended to")
		return
	}
	c.storeSel, c.storeSet = val, true
}

func (c *confReader) applyLines(content, dir, source string, depth, idx int) {
	for n, line := range strings.Split(content, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		where := fmt.Sprintf("%s line %d", source, n+1)
		if fields := strings.Fields(line); fields[0] == "include" || fields[0] == "!include" {
			if !c.include(fields, dir, where, depth) {
				return
			}
			continue
		}
		c.assign(line, where, idx)
	}
}

// include follows one include or !include directive. It reports false when the read must stop: the budget of
// include directives is spent.
func (c *confReader) include(fields []string, dir, where string, depth int) bool {
	if len(fields) != 2 {
		c.fail("%s: malformed %s line", where, fields[0])
		return true
	}
	if c.includes++; c.includes > maxConfIncludes {
		c.fail("configuration read budget of %d include directives exceeded at %s", maxConfIncludes, where)
		return false
	}
	p := fields[1]
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	c.applyFile(p, fields[0] == "!include", depth+1)
	return true
}

// assign records one "name = value" line: the store selector, and the line itself when it is trust-relevant.
func (c *confReader) assign(line, where string, idx int) {
	// Nix reads a setting as words, split on ASCII space, tab and line breaks only: the name, a word that is
	// exactly "=", then the value's words joined by one space.
	words := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == '\r' })
	if len(words) < 2 || words[1] != "=" {
		c.fail("%s is not a setting (expected name = value, with the equals sign a word of its own)", where)
		return
	}
	name, val := words[0], strings.Join(words[2:], " ")
	if strings.TrimPrefix(name, "extra-") == storeKey {
		c.applyStoreSel(strings.HasPrefix(name, "extra-"), val)
	}
	if isTrustKey(name) {
		c.lines = append(c.lines, ConfLine{Source: idx, Name: name, Value: c.clean(name, val)})
	}
}

// applyFile reads one file and what it includes. A file that is absent is normal, as Nix ignores it; one that
// exists but cannot be read in full, or a required include that is missing, makes the configuration incomplete.
func (c *confReader) applyFile(path string, optional bool, depth int) {
	path, placed := stepPath(c.wd, path)
	if !placed {
		c.fail("%s is a relative path and the step's working directory is not known", path)
		return
	}
	if depth > maxConfInclude {
		c.fail("includes nest deeper than %d at %s", maxConfInclude, path)
		return
	}
	if c.spent {
		return
	}
	f, err := os.Open(path) //nolint:gosec // G304: a Nix configuration file path
	if err != nil {
		switch {
		case os.IsNotExist(err) && (optional || depth == 0):
			// An absent top-level file, or a missing "!include", is normal.
		case os.IsNotExist(err):
			c.fail("included file %s does not exist", path)
		default:
			c.fail("%s: %v", path, err)
		}
		return
	}
	defer func() { _ = f.Close() }()
	// No file is read past what is left of the budget.
	room := min(maxConfBytes, maxConfTotalBytes-c.total)
	b, err := io.ReadAll(io.LimitReader(f, int64(room)+1))
	if err != nil {
		c.fail("%s could not be read: %v", path, err)
		return
	}
	// Every byte read is charged, a file that is then refused included: naming one oversized file again and
	// again cannot read more than the budget.
	c.total += len(b)
	switch {
	case len(b) > room && room < maxConfBytes:
		c.spent = true
		c.fail("configuration read budget of %d bytes exceeded at %s", maxConfTotalBytes, path)
		return
	case len(b) > maxConfBytes:
		c.fail("%s could not be read within %d bytes", path, maxConfBytes)
		return
	}
	sum := sha256.Sum256(b)
	c.files = append(c.files, ConfFile{Path: path, SHA256: hex.EncodeToString(sum[:]), Scope: c.scope, Size: int64(len(b))})
	c.applyLines(string(b), filepath.Dir(path), path, depth, len(c.files)-1)
}

// applyEnv applies NIX_CONFIG, which has no file.
func (c *confReader) applyEnv(text string) {
	sum := sha256.Sum256([]byte(text))
	c.files = append(c.files, ConfFile{Path: envConfig, SHA256: hex.EncodeToString(sum[:]), Scope: c.scope, Size: int64(len(text))})
	c.applyLines(text, c.wd, envConfig, 0, len(c.files)-1)
}

// userConfFiles are the user configuration files, highest priority first.
// lookupFunc reads an environment variable and says whether it is set. A variable set to nothing is not the
// same as one that is not set: NIX_USER_CONF_FILES= switches user configuration off.
type lookupFunc func(string) (string, bool)

// userConfFiles are the user configuration files in priority order, highest first, or why they cannot be
// determined. NIX_USER_CONF_FILES, when set, is the whole list, and set to nothing it is an empty one.
func userConfFiles(lookup lookupFunc) ([]string, string) {
	if v, set := lookup("NIX_USER_CONF_FILES"); set {
		return nonEmpty(filepath.SplitList(v)), ""
	}
	var user []string
	cfg, set := lookup("XDG_CONFIG_HOME")
	switch {
	case set && cfg == "":
		// What Nix does with an empty XDG_CONFIG_HOME is not something to guess at.
		return nil, "XDG_CONFIG_HOME is set to nothing, so where Nix looks for the user configuration is not determined"
	case !set:
		home, _ := lookup("HOME")
		if home == "" {
			// Nix would take the account's home directory from the password database.
			return nil, "neither XDG_CONFIG_HOME nor HOME is set, so where Nix looks for the user configuration is not determined"
		}
		cfg = filepath.Join(home, ".config")
	}
	if cfg != "" {
		user = append(user, filepath.Join(cfg, "nix", "nix.conf"))
	}
	dirs, set := lookup("XDG_CONFIG_DIRS")
	if !set {
		dirs = "/etc/xdg"
	}
	for _, d := range nonEmpty(filepath.SplitList(dirs)) {
		user = append(user, filepath.Join(d, "nix", "nix.conf"))
	}
	return user, ""
}

// nonEmpty drops the empty entries of a list of paths, as Nix does: "/etc/xdg:" is one directory.
func nonEmpty(list []string) []string {
	out := make([]string, 0, len(list))
	for _, e := range list {
		if e != "" {
			out = append(out, e)
		}
	}
	return out
}

// redirecting are the variables that change which configuration is read. NIX_REMOTE selects the store.
var redirecting = []string{"NIX_CONF_DIR", "NIX_USER_CONF_FILES", envConfig, "NIX_REMOTE", "NIX_DAEMON_SOCKET_PATH", "NIX_STORE_DIR", "NIX_STATE_DIR"}

// storeSelectors are the variables that point Nix at a daemon or a store tree. None is interpreted: any one set
// means the store the step used cannot be tied to the one whose paths are hashed.
var storeSelectors = []string{"NIX_DAEMON_SOCKET_PATH", "NIX_STORE_DIR", "NIX_STATE_DIR"}

// readTrust reads the Nix configuration the way Nix layers it: the system file
// (NIX_CONF_DIR, default /etc/nix), then the user files from the last of
// NIX_USER_CONF_FILES (or of XDG_CONFIG_HOME and XDG_CONFIG_DIRS) to the first,
// then NIX_CONFIG, following include and !include. It records what each input
// says and leaves the interpretation to a policy.
//
// It reports whether the read was complete. A value that cannot be used, a file
// that exists but cannot be read in full, a line that is not a setting, or an
// include that cannot be followed means some of what Nix would read is not in
// the record, and anything that depends on the effective settings, the store
// selector among them, is then unknown.
func readTrust(lookup lookupFunc, defaultConfDir, wd string) (Trust, []string) {
	c := newConfReader()
	c.wd = wd

	confDir := defaultConfDir
	if v, set := lookup("NIX_CONF_DIR"); set {
		if strings.TrimSpace(v) == "" {
			c.fail("NIX_CONF_DIR is set to an unusable value")
		} else {
			confDir = v
		}
	}
	if confDir == "" {
		confDir = "/etc/nix"
	}
	if c.complete {
		c.applyFile(filepath.Join(confDir, "nix.conf"), true, 0)
	}

	c.scope = "user"
	if v, set := lookup("NIX_USER_CONF_FILES"); set && v != "" && strings.TrimSpace(v) == "" {
		c.fail("NIX_USER_CONF_FILES is set to an unusable value")
	} else if user, why := userConfFiles(lookup); why != "" {
		c.fail("%s", why)
	} else {
		for i := len(user) - 1; i >= 0; i-- {
			c.applyFile(user[i], true, 0)
		}
	}

	c.scope = "env"
	if env, _ := lookup(envConfig); env != "" {
		c.applyEnv(env)
	}

	t := Trust{Sources: c.files, Lines: c.lines, Redirects: redirectsOf(lookup), storeSel: c.storeSel, storeSet: c.storeSet, complete: c.complete}
	if t.Sources == nil {
		t.Sources = []ConfFile{}
	}
	for r := range c.redactions {
		t.Redactions = append(t.Redactions, r)
	}
	sort.Strings(t.Redactions)
	return t, c.gaps
}

// redirectsOf records which of the redirecting variables are set. Paths are recorded as given; a store URL has
// its credentials removed; NIX_CONFIG's text is a source of its own.
func redirectsOf(lookup lookupFunc) []Redirect {
	out := make([]Redirect, 0, len(redirecting))
	for _, v := range redirecting {
		val, set := lookup(v)
		r := Redirect{Var: v, Set: set}
		switch v {
		case envConfig:
		case "NIX_REMOTE":
			r.Value, _ = redactURL(val)
		default:
			r.Value = val
		}
		out = append(out, r)
	}
	return out
}
