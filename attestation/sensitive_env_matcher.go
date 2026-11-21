// Copyright 2024 The Witness Contributors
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

import (
	"strings"
	"sync"

	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/gobwas/glob"
)

// SensitiveEnvMatcher decides whether an environment variable NAME is on a
// sensitive list: exact entries match case-insensitively, entries with a '*'
// are globs matched against the upper-cased name. Keys in the exclude set
// (matched exactly, as the user typed them) are never sensitive. It is the one
// matcher behind the environment attestor's obfuscation and the command-run
// attestor's output scrub, so a name cannot be secret to one and ordinary to
// the other.
type SensitiveEnvMatcher struct {
	exact   map[string]struct{}
	globs   []glob.Glob
	exclude map[string]struct{}
}

// NewSensitiveEnvMatcher compiles list (the final sensitive list: defaults
// plus the user's additions) and exclude.
func NewSensitiveEnvMatcher(list, exclude map[string]struct{}) *SensitiveEnvMatcher {
	m := &SensitiveEnvMatcher{
		exact:   make(map[string]struct{}, len(list)),
		exclude: exclude,
	}
	for k := range list {
		if strings.Contains(k, "*") {
			g, err := glob.Compile(strings.ToUpper(k))
			if err != nil {
				log.Errorf("sensitive env glob pattern could not be interpreted: %v", err)
				continue
			}
			m.globs = append(m.globs, g)
			continue
		}
		m.exact[strings.ToUpper(k)] = struct{}{}
	}
	return m
}

// Match reports whether the variable name is sensitive.
func (m *SensitiveEnvMatcher) Match(key string) bool {
	if _, excluded := m.exclude[key]; excluded {
		return false
	}
	return m.matchIgnoringExclude(key)
}

func (m *SensitiveEnvMatcher) matchIgnoringExclude(key string) bool {
	upper := strings.ToUpper(key)
	if _, ok := m.exact[upper]; ok {
		return true
	}
	for _, g := range m.globs {
		if safeGlobMatch(g, upper) {
			return true
		}
	}
	return false
}

// safeGlobMatch treats a panic inside gobwas/glob (it can panic on patterns
// that compile) as a non-match.
func safeGlobMatch(g glob.Glob, s string) (matched bool) {
	defer func() {
		if r := recover(); r != nil {
			matched = false
		}
	}()
	return g.Match(s)
}

// coreSecretNameSubstrings are the names that are secrets wherever they
// appear, with no false-positive risk worth a guard. They are on whatever the
// operator does to the key list, including WithDisableDefaultSensitiveList.
var coreSecretNameSubstrings = []string{
	"TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASSPHRASE", "CREDENTIAL",
	"PRIVATE_KEY", "ACCESS_KEY", "APIKEY", "API_KEY", "SIGNING_KEY", "SSH_KEY",
}

// ambiguousSensitivePatterns are default-list globs that also match innocent
// names (*KEY* matches MONKEY_NAME, *PAT* matches PATH, *AUTH* matches
// AUTHOR). The environment attestor obfuscates the match anyway, where a false
// positive costs one value. A scrub that rewrites text the value appears in
// cannot afford it, so SecretNames takes these only when the keyword stands
// alone as a word of the name (DEPLOY_KEY, GH_PAT, DB_PWD).
var ambiguousSensitivePatterns = map[string]string{
	"*KEY*": "KEY", "*PAT*": "PAT", "*AUTH*": "AUTH",
	"*CRED*": "CRED", "*PWD*": "PWD", "*DSN*": "DSN",
}

// SecretNames decides which names are credentials for the places that scrub
// VALUES out of text, such as the "-Dkey=value" words of an environment value. It is the
// sensitive-key matcher plus the false-positive guards that scrubbing
// needs, and it caches its answers: a scrub asks about every environment
// variable for every traced process.
type SecretNames struct {
	matcher  *SensitiveEnvMatcher
	keywords map[string]struct{}
	cache    sync.Map // string -> bool
	keyCache sync.Map // string -> bool
}

// NewSecretNames builds the policy from the final sensitive list and the
// exclude set. The ambiguous globs in list are held to their keyword rule;
// every other entry, an exact name the user added included, matches as the
// matcher says.
func NewSecretNames(list, exclude map[string]struct{}) *SecretNames {
	direct := make(map[string]struct{}, len(list))
	keywords := map[string]struct{}{}
	for k := range list {
		if kw, ok := ambiguousSensitivePatterns[strings.ToUpper(k)]; ok {
			keywords[kw] = struct{}{}
			if kw == "KEY" {
				keywords["KEYS"] = struct{}{}
			}
			if kw == "CRED" {
				keywords["CREDS"] = struct{}{}
			}
			continue
		}
		direct[k] = struct{}{}
	}
	return &SecretNames{
		matcher:  NewSensitiveEnvMatcher(direct, exclude),
		keywords: keywords,
	}
}

// IsSecretVar reports whether a variable name is a credential, with '.' and
// '-' read as '_' ("http.proxyPassword", "client-secret"). It is the question
// asked of a variable in the PARENT environment, so the operator's exclude
// list applies: excluding GITHUB_TOKEN says the value of that variable is not
// secret, and nothing more.
func (s *SecretNames) IsSecretVar(name string) bool {
	if v, ok := s.cache.Load(name); ok {
		cached, _ := v.(bool)
		return cached
	}
	r := s.isSecretVar(name, true)
	s.cache.Store(name, r)
	return r
}

func (s *SecretNames) isSecretVar(name string, honorExclude bool) bool {
	if _, excluded := s.matcher.exclude[name]; honorExclude && excluded {
		return false
	}
	norm := strings.NewReplacer(".", "_", "-", "_").Replace(strings.ToUpper(name))
	for _, sub := range coreSecretNameSubstrings {
		if strings.Contains(norm, sub) {
			return true
		}
	}
	if s.matcher.matchIgnoringExclude(name) || s.matcher.matchIgnoringExclude(norm) {
		return true
	}
	if norm == "PWD" || norm == "OLDPWD" {
		return false
	}
	for _, suffix := range []string{"PATH", "HOME", "SOCK", "SOCKET"} {
		if strings.HasSuffix(norm, suffix) {
			return false
		}
	}
	for _, word := range strings.Split(norm, "_") {
		if _, ok := s.keywords[word]; ok {
			return true
		}
	}
	return false
}

// IsSecretKeyName is the question asked of a key or flag typed into a value or
// an argv element ("-Dpassword=x", "GITHUB_TOKEN=x" after env): a name that
// ends in FILE, PATH or DIR points at a secret and is not one. The exclude
// list does not apply: it speaks for the variables of the parent environment,
// and a credential typed under the same name into a command is a different
// value that nothing else records.
func (s *SecretNames) IsSecretKeyName(key string) bool {
	if v, ok := s.keyCache.Load(key); ok {
		cached, _ := v.(bool)
		return cached
	}
	r := s.isSecretKeyName(key)
	s.keyCache.Store(key, r)
	return r
}

func (s *SecretNames) isSecretKeyName(key string) bool {
	norm := strings.NewReplacer(".", "_", "-", "_").Replace(strings.ToUpper(key))
	for _, suffix := range []string{"FILE", "PATH", "DIR"} {
		if strings.HasSuffix(norm, suffix) {
			return false
		}
	}
	return s.isSecretVar(key, false)
}
