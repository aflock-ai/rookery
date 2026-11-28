package archivista

import (
	"strings"
	"sync/atomic"
)

// The process-wide User-Agent every Client sends, so a server can tell which
// tool and subcommand made a request (PDB-41: 63k downloads and 42k queries a
// day arrived as "Go-http-client/2.0" and could only be attributed by cadence).
// A CLI sets it once at startup from its command path; a library user that
// never sets it keeps Go's default. It carries the tool, its version and the
// subcommand only: never a host name, a token, a flag or an argument.
var processUserAgent atomic.Value // string

// SetProcessUserAgent sets the User-Agent every Client sends from now on. An
// explicit User-Agent passed through WithHeaders still wins.
func SetProcessUserAgent(ua string) { processUserAgent.Store(ua) }

// ProcessUserAgent is the value SetProcessUserAgent last set, or "".
func ProcessUserAgent() string {
	s, _ := processUserAgent.Load().(string)
	return s
}

const userAgentPartMax = 64

// UserAgent is "<tool>/<version> (<subcommand>)", or "<tool>/<version>" with
// no subcommand. Tool and version keep only [A-Za-z0-9._+-]; the subcommand
// keeps only words that look like command names (a lowercase letter, then
// lowercase letters, digits or '-'), so flags, paths and values with other
// characters are dropped. That filter is a second guard, not the first: a
// lowercase alphanumeric argument would pass it, so callers pass a command
// path (cobra's CommandPath) and never raw arguments. Each part is capped.
func UserAgent(tool, version, subcommand string) string {
	tool = keepToken(tool)
	version = keepToken(version)
	if version == "" {
		version = "dev"
	}
	var words []string
	n := 0
	for _, w := range strings.Fields(subcommand) {
		if !isCommandWord(w) || n+len(w)+1 > userAgentPartMax {
			continue
		}
		words = append(words, w)
		n += len(w) + 1
	}
	ua := tool + "/" + version
	if len(words) > 0 {
		ua += " (" + strings.Join(words, " ") + ")"
	}
	return ua
}

func keepToken(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= userAgentPartMax {
			break
		}
		if r < 0x80 && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._+-", r)) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isCommandWord(w string) bool {
	if w == "" || w[0] < 'a' || w[0] > 'z' {
		return false
	}
	for i := 0; i < len(w); i++ {
		c := w[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
