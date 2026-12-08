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

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/pelletier/go-toml/v2"
)

// A coding agent registered against cilockd's old loopback URL
// (http://127.0.0.1:7717/mcp, the /mcp card's preview lines before the socket
// flip) reaches no cilockd now, and on a shared host whoever binds the port
// answers it (docs/design/planned/cilockd-mcp-socket.md D13). These checks find
// such an entry in the client configs `cilock mcp config` writes for, and say
// how to remove it. They read the files and never write them.

const (
	checkNameMCPLoopbackEntry = "mcp-loopback-entry"
	schemeHTTP                = "http"
	schemeHTTPS               = "https"
	oldLoopbackPort           = "7717"
)

// staleRegistration is one client entry that points at the loopback URL. The
// URL itself is not kept: it can carry a credential, and the file and the
// entry's name are enough to find it.
type staleRegistration struct {
	File, Name string
	// Remove is what removes it: the client's own command, or the edit.
	Remove string
}

func (s staleRegistration) String() string {
	return fmt.Sprintf("%s registers %q at cilockd's old loopback address (port 7717), which a flagless cilock -d no longer serves; unless you run cilockd on loopback TCP on purpose (--listen or CILOCKD_LISTEN), remove it with: %s, then add the line `cilock mcp config <client>` prints", s.File, s.Name, s.Remove)
}

// isLoopbackMCPURL is true for an http(s) URL on a loopback name at cilockd's
// old port.
func isLoopbackMCPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS) || u.Port() != oldLoopbackPort {
		return false
	}
	switch strings.ToLower(u.Hostname()) {
	case "127.0.0.1", "localhost", "::1":
		return true
	}
	return false
}

// staleConfig is one client config file and how to read entries out of it.
type staleConfig struct {
	path  string
	parse func(raw []byte, file string) ([]staleRegistration, error)
}

// jsonServers reads a name -> {url|httpUrl} map from a JSON object.
func jsonServers(servers map[string]json.RawMessage, file string, remove func(name string) string) []staleRegistration {
	var out []staleRegistration
	for name, raw := range servers {
		var e struct {
			URL     string `json:"url"`
			HTTPURL string `json:"httpUrl"`
		}
		if json.Unmarshal(raw, &e) != nil {
			continue
		}
		for _, u := range []string{e.URL, e.HTTPURL} {
			if isLoopbackMCPURL(u) {
				out = append(out, staleRegistration{File: file, Name: name, Remove: remove(name)})
				break
			}
		}
	}
	return out
}

func editOut(key, file string) func(string) string {
	return func(name string) string { return fmt.Sprintf("delete the %q entry under %s in %s", name, key, file) }
}

func claudeRemove(scope string) func(string) string {
	return func(name string) string { return shellJoin("claude", "mcp", "remove", "--scope", scope, name) }
}

// codexHome is the directory `codex mcp remove` edits: $CODEX_HOME when set,
// else ~/.codex. The scan reads that one, so the removal it prints acts on the
// file it named.
func codexHome(home string) string {
	if d := os.Getenv("CODEX_HOME"); d != "" {
		return d
	}
	return filepath.Join(home, ".codex")
}

// claudeJSON is the file `claude mcp remove` edits for user and local scope:
// .claude.json in $CLAUDE_CONFIG_DIR when set, else in the home directory.
func claudeJSON(home string) string {
	if d := os.Getenv("CLAUDE_CONFIG_DIR"); d != "" {
		return filepath.Join(d, ".claude.json")
	}
	return filepath.Join(home, ".claude.json")
}

// openCodeUserConfigs are OpenCode's own config files outside the project:
// opencode.json in its config directory ($OPENCODE_CONFIG_DIR, else
// $XDG_CONFIG_HOME/opencode, else ~/.config/opencode) and the file
// $OPENCODE_CONFIG names, as opencode.json or opencode.jsonc. Source, opencode dev 383873d1:
// packages/util/src/global-roots.ts:7, packages/util/src/global.ts:79,
// packages/cli/src/server-process.ts:132, packages/core/src/config/discovery.ts:13,160.
func openCodeUserConfigs(home string) []string {
	dir := os.Getenv("OPENCODE_CONFIG_DIR")
	if dir == "" {
		base := os.Getenv("XDG_CONFIG_HOME")
		if base == "" {
			base = filepath.Join(home, ".config")
		}
		dir = filepath.Join(base, "opencode")
	}
	out := []string{filepath.Join(dir, "opencode.json"), filepath.Join(dir, "opencode.jsonc")}
	if f := os.Getenv("OPENCODE_CONFIG"); f != "" && f != out[0] && f != out[1] {
		out = append(out, f)
	}
	return out
}

func staleConfigs(cwd, home string) []staleConfig {
	// .mcp.json (Claude Code, project scope) and the Gemini settings share a shape.
	servers := func(remove func(file string) func(string) string) func([]byte, string) ([]staleRegistration, error) {
		return func(raw []byte, file string) ([]staleRegistration, error) {
			var doc struct {
				MCPServers map[string]json.RawMessage `json:"mcpServers"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				return nil, err
			}
			return jsonServers(doc.MCPServers, file, remove(file)), nil
		}
	}
	configs := []staleConfig{
		{filepath.Join(cwd, ".mcp.json"), servers(func(string) func(string) string { return claudeRemove("project") })},
		{claudeJSON(home), func(raw []byte, file string) ([]staleRegistration, error) {
			// User scope at the top, local scope under this project's path.
			var doc struct {
				MCPServers map[string]json.RawMessage `json:"mcpServers"`
				Projects   map[string]struct {
					MCPServers map[string]json.RawMessage `json:"mcpServers"`
				} `json:"projects"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				return nil, err
			}
			out := jsonServers(doc.MCPServers, file, claudeRemove("user"))
			return append(out, jsonServers(doc.Projects[cwd].MCPServers, file, claudeRemove("local"))...), nil
		}},
		{filepath.Join(codexHome(home), "config.toml"), func(raw []byte, file string) ([]staleRegistration, error) {
			var doc struct {
				Servers map[string]struct {
					URL string `toml:"url"`
				} `toml:"mcp_servers"`
			}
			if err := toml.Unmarshal(raw, &doc); err != nil {
				return nil, err
			}
			var out []staleRegistration
			for name, e := range doc.Servers {
				if isLoopbackMCPURL(e.URL) {
					out = append(out, staleRegistration{File: file, Name: name, Remove: shellJoin("codex", "mcp", "remove", name)})
				}
			}
			return out, nil
		}},
		{filepath.Join(cwd, ".gemini", "settings.json"), servers(func(file string) func(string) string { return editOut("mcpServers", file) })},
		{filepath.Join(home, ".gemini", "settings.json"), servers(func(file string) func(string) string { return editOut("mcpServers", file) })},
	}
	openCode := func(raw []byte, file string) ([]staleRegistration, error) {
		var doc struct {
			MCP map[string]json.RawMessage `json:"mcp"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, err
		}
		return jsonServers(doc.MCP, file, editOut("mcp", file)), nil
	}
	// opencode.jsonc may carry comments, which this strict JSON reader cannot
	// parse: such a file is reported as not checked, never as clean.
	ocPaths := append([]string{filepath.Join(cwd, "opencode.json"), filepath.Join(cwd, "opencode.jsonc")}, openCodeUserConfigs(home)...)
	oc := make([]staleConfig, 0, len(ocPaths))
	for _, p := range ocPaths {
		oc = append(oc, staleConfig{p, openCode})
	}
	return append(oc, configs...)
}

// maxClientConfig bounds one config read; ~/.claude.json carries history and
// runs to a few MiB.
const maxClientConfig = 32 << 20

// readClientConfig reads path only if, once open, it is a regular file no
// larger than maxClientConfig. It opens without blocking, so a FIFO a checkout
// put at the path never stalls `cilock mcp`, and it checks the descriptor it
// reads, not the name.
func readClientConfig(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- one of the fixed client config paths under the working or home directory, read only
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Size() > maxClientConfig {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxClientConfig)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxClientConfig+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxClientConfig {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxClientConfig)
	}
	return raw, nil
}

// findStaleRegistrations reads each known client config under cwd and home.
// A file that is absent is fine; one that cannot be read or parsed is named in
// unchecked, never taken as clean.
func findStaleRegistrations(cwd, home string) (found []staleRegistration, unchecked []string) {
	for _, c := range staleConfigs(cwd, home) {
		if !filepath.IsAbs(c.path) {
			continue // no working or home directory to look in
		}
		raw, err := readClientConfig(c.path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			unchecked = append(unchecked, c.path)
			continue
		}
		regs, err := c.parse(raw, c.path)
		if err != nil {
			unchecked = append(unchecked, c.path)
			continue
		}
		found = append(found, regs...)
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].File != found[j].File {
			return found[i].File < found[j].File
		}
		return found[i].Name < found[j].Name
	})
	return found, unchecked
}

// staleRoots is where to look: the working directory and the home directory.
func staleRoots() (cwd, home string) {
	cwd, _ = os.Getwd()
	home, _ = os.UserHomeDir()
	return cwd, home
}

// warnStaleRegistrations writes one line per stale entry and per file it could
// not check. `cilock mcp` (on stderr) and a cilockd serving the owner socket
// call it at start.
func warnStaleRegistrations(w io.Writer, who, cwd, home string) {
	found, unchecked := findStaleRegistrations(cwd, home)
	for _, s := range found {
		_, _ = fmt.Fprintln(w, who+": warning: "+s.String())
	}
	for _, f := range unchecked {
		_, _ = fmt.Fprintf(w, "%s: could not check %s for an entry at the old loopback address\n", who, f)
	}
}

// staleRegistrationCheck is `cilock doctor`'s row for the same finding.
func staleRegistrationCheck(cwd, home string) DoctorCheck {
	found, unchecked := findStaleRegistrations(cwd, home)
	c := DoctorCheck{Name: checkNameMCPLoopbackEntry, Status: doctorPass, Detail: "no known MCP client config registers cilockd's old loopback URL"}
	lines := make([]string, 0, len(found)+len(unchecked))
	for _, s := range found {
		lines = append(lines, s.String())
	}
	for _, f := range unchecked {
		lines = append(lines, "could not check "+f)
	}
	if len(found) > 0 {
		c.Status = doctorWarn
		c.Hint = "unless you serve cilockd on loopback TCP on purpose (--listen or CILOCKD_LISTEN), remove each entry with the command named, then register cilockd with the line `cilock mcp config <client>` prints"
	}
	if len(lines) > 0 {
		c.Detail = strings.Join(lines, "; ")
		if len(found) == 0 {
			c.Status = doctorSkip
		}
	}
	return c
}
