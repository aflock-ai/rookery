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
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/workflow"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/cievidence"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/cirun"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

// ciStoreDeadline bounds one platform read the runner makes for a run's
// evidence, and ciStoreMaxBytes the collection it reads back.
const (
	ciStoreDeadline = 30 * time.Second
	ciStoreMaxBytes = 64 << 20
)

// ownerDaemonConfig is what the per-user daemon serves on its owner-only
// socket: the daemon's tools and relay, the CI tools, and the owner as the one
// registered caller. The system-service listener (daemonConfig alone) serves no
// CI tool. One function builds it, so the test that holds the wiring holds what
// serveOwner serves.
func ownerDaemonConfig(id *cilockd.Identity, platform, version, listener string, uid int) (cilockd.Config, error) {
	cfg, err := daemonConfig(id, platform, version)
	if err != nil {
		return cilockd.Config{}, err
	}
	cfg.Listener = listener
	cfg.CI = daemonCITools(platform)
	cfg.Registry = cilockd.OwnerRegistry{UID: uint32(uid)} // #nosec G115 -- a uid is never negative
	return cfg, nil
}

// daemonCITools is the ci_run and ci_result surface. cilockd runs what the
// agent asks in its registered checkout and reads no gate: the agent reads the
// policy and Pushgate grades the push
// (docs/design/planned/cilockd-agent-led-gates.md, section 9.1 R6). A daemon
// that cannot build its runner still serves the tools, and ci_run answers
// ci-no-runner.
func daemonCITools(platform string) *cilockd.CITools {
	var runner cilockd.Runner
	r, err := daemonCIRunner(platform)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "cilockd: ci_run has no runner: %v\n", err)
	} else {
		runner = r
	}
	t := cilockd.NewCITools(cilockd.RegisteredWorkspace{}, runner)
	t.Attestors = registryHas
	t.Log = os.Stderr
	return t
}

// registryHas reads the attestor registry this cilock was built with, the
// same one `cilock run` resolves -a and the --attestor-<name>-<option> flags
// from (options.RunOptions.AddFlags).
func registryHas(attestor, option string) bool {
	if _, ok := attestation.FactoryByName(attestor); !ok {
		return false
	}
	if option == "" {
		return true
	}
	for _, o := range attestation.AttestorOptions(attestor) {
		if o.Name() == option {
			return true
		}
	}
	return false
}

// daemonCIRunner is the run backend: the daemon's own cilock image runs the
// agent's request as the enrolled agent, and a collection is offered as
// evidence only when it verifies against the platform's own trust, signed by
// that agent, and the platform holds the same bytes under the run's nonce
// alone. Every platform read uses the same agent's bearer.
func daemonCIRunner(platform string) (*cirun.Runner, error) {
	canon, err := mcptools.CanonicalPlatformURL(platform)
	if err != nil {
		return nil, err
	}
	self, err := daemonSelfExecutable()
	if err != nil {
		return nil, err
	}
	store := &ciStore{platform: canon, bearer: func() (string, error) { return enrolledAgentBearer(platform) }}
	return &cirun.Runner{
		Cilock:   self,
		Platform: canon,
		Profile:  environMap(os.Environ()),
		Signer:   func() (string, error) { return enrolledAgentSPIFFE(platform) },
		Verify: func(raw []byte, want cievidence.Want) error {
			tr, err := cievidence.TrustFromPlatform(canon)
			if err != nil {
				return err
			}
			return cievidence.Verify(raw, tr, want)
		},
		Collections: store.collections,
		Stored:      store.stored,
	}, nil
}

// daemonSelfExecutable is the cilock a run executes: the daemon's own image.
// On Linux /proc/self/exe names the file the daemon started from even after
// an upgrade replaces the pathname, so a run never executes a binary the
// daemon did not; elsewhere it is the executable's absolute path.
func daemonSelfExecutable() (string, error) {
	if runtime.GOOS == "linux" {
		return "/proc/self/exe", nil
	}
	return os.Executable()
}

func environMap(environ []string) map[string]string {
	m := make(map[string]string, len(environ))
	for _, kv := range environ {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			m[k] = v
		}
	}
	return m
}

// enrolledAgentSPIFFE is the identity a run's evidence must be signed by: the
// agent `cilock run` resolves for the platform, the same way.
func enrolledAgentSPIFFE(platform string) (string, error) {
	cred, err := auth.ResolveAgentCredential(platform)
	if err != nil {
		return "", err
	}
	if cred == nil || cred.TrustDomain == "" {
		return "", errNoAgent
	}
	return agentSPIFFEID(cred), nil
}

// ciStore reads the platform's Archivista for the runner, with the enrolled
// agent's bearer, following no redirect.
type ciStore struct {
	platform string
	bearer   func() (string, error)
	http     *http.Client // nil: a client with ciStoreDeadline; a test sets its TLS server's
}

func (s *ciStore) client() (*archivista.Client, error) {
	tok, err := s.bearer()
	if err != nil {
		return nil, fmt.Errorf("agent bearer: %w", err)
	}
	hc := http.Client{Timeout: ciStoreDeadline}
	if s.http != nil {
		hc = *s.http
	}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return archivista.New(s.platform+"/archivista",
		archivista.WithAuthTokenSource(func() (string, error) { return tok, nil }), archivista.WithHTTPClient(&hc)), nil
}

// collections lists every stored collection carrying the run's nonce subject,
// to exhaustion. The digest is the one `cilock run --subjects` gives the name,
// from the same parser, whatever algorithm that is. A failed search is an error, never an empty list.
func (s *ciStore) collections(ctx context.Context, nonce string) ([]string, error) {
	if nonce == "" {
		return nil, errors.New("a lookup needs the run's nonce")
	}
	name := cievidence.NonceSubject(nonce)
	_, subjects, err := workflow.ParseSubjectFlagsOrdered([]string{name})
	if err != nil {
		return nil, err
	}
	digests := slices.Collect(maps.Values(subjects[name]))
	if len(digests) != 1 || digests[0] == "" {
		return nil, errors.New("the nonce subject does not have exactly one digest")
	}
	c, err := s.client()
	if err != nil {
		return nil, err
	}
	return c.SearchGitoidsBySubjects(ctx, digests, nil)
}

// stored says whether the platform holds exactly raw under gitoid. The file
// the runner read is one the measured command can rewrite after cilock
// uploaded it, so its gitoid names an Archivista object only if the
// platform's copy is the same bytes.
func (s *ciStore) stored(ctx context.Context, gitoid string, raw []byte) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	got, err := c.DownloadRawBounded(ctx, gitoid, ciStoreMaxBytes)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, raw) {
		return errors.New("the stored object is not the collection the run left")
	}
	return nil
}
