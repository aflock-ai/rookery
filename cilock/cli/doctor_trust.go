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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/spf13/cobra"
)

// The trust-pool row (judge docs/design/planned/doctor-trust-probe.md): doctor
// signs the platform's probe payload with the signer the run will use and asks
// whether the tenant's trust pool verifies it. The platform stores nothing.
const (
	checkNameTrustPool = "trust-pool"

	trustProbePayloadType   = "application/vnd.testifysec.trust-probe+json"
	trustProbeVersion       = 1
	trustProbeChallengePath = "/trust-probe/challenge"
	trustProbePath          = "/trust-probe"
	// trustProbeMaxReply bounds a reply: the challenge and the answer are a
	// few hundred bytes.
	trustProbeMaxReply = 64 << 10

	// signerProviderDebug is the debug signer's provider name, which makes a
	// fresh key on every run.
	signerProviderDebug = "debug"
)

// errTrustProbeUnsupported is a platform that has no probe routes.
var errTrustProbeUnsupported = errors.New("the platform has no trust probe (it predates this cilock)")

// doctorTrustProbe asks the platform and doctorResolveCredential reads the
// credential store; tests stub them.
var (
	doctorTrustProbe        = trustProbe
	doctorResolveCredential = auth.Resolve
)

// trustProbe fetches the probe payload from archivistaURL, signs it with
// signers and returns the platform's state and the signed envelope. Any state
// other than the three, and any version but 1, is an error.
func trustProbe(ctx context.Context, archivistaURL, bearer string, signers []cryptoutil.Signer) (string, dsse.Envelope, error) {
	if err := platformconfig.RequireSecurePlatformURL(archivistaURL); err != nil {
		return "", dsse.Envelope{}, err
	}
	base := strings.TrimRight(archivistaURL, "/")
	var challenge struct {
		Version     int    `json:"version"`
		PayloadType string `json:"payload_type"`
		Payload     []byte `json:"payload"`
	}
	if err := trustProbePost(ctx, base+trustProbeChallengePath, bearer, nil, &challenge); err != nil {
		return "", dsse.Envelope{}, err
	}
	if challenge.Version != trustProbeVersion || challenge.PayloadType != trustProbePayloadType || len(challenge.Payload) == 0 {
		return "", dsse.Envelope{}, fmt.Errorf("the platform answered a trust-probe challenge this cilock does not read")
	}
	env, err := dsse.Sign(challenge.PayloadType, bytes.NewReader(challenge.Payload), dsse.SignWithSigners(signers...))
	if err != nil {
		return "", dsse.Envelope{}, fmt.Errorf("sign the trust probe: %w", err)
	}
	body, err := json.Marshal(env)
	if err != nil {
		return "", env, fmt.Errorf("encode the trust probe: %w", err)
	}
	var reply struct {
		Version int    `json:"version"`
		State   string `json:"state"`
	}
	if err := trustProbePost(ctx, base+trustProbePath, bearer, body, &reply); err != nil {
		return "", env, err
	}
	switch {
	case reply.Version != trustProbeVersion:
	case reply.State == archivista.UploadTrustVerified, reply.State == archivista.UploadTrustRejected, reply.State == archivista.UploadTrustUnknown:
		return reply.State, env, nil
	}
	return "", env, fmt.Errorf("the platform answered a trust probe this cilock does not read")
}

// trustProbePost POSTs body with the session bearer and decodes a 200 into out.
func trustProbePost(ctx context.Context, endpoint, bearer string, body []byte, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build trust-probe request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	// No redirect is followed: one to another path on the same host is
	// another Archivista and another pool, and its answer is not this one's.
	// A 3xx is then an answer doctor does not read.
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		// The transport error names the URL; the report never carries one.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("trust-probe request: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck // best-effort cleanup
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, trustProbeMaxReply+1))
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return errTrustProbeUnsupported
	default:
		// The status alone: a body is not this cilock's to print, and a proxy
		// that echoes the request would put its headers in the report.
		return fmt.Errorf("the platform answered %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	// A 200 is read whole or not at all: a reply cut by a read error or the
	// cap is no answer, whatever prefix of it parses.
	switch {
	case readErr != nil:
		return fmt.Errorf("read trust-probe reply: %w", readErr)
	case len(raw) > trustProbeMaxReply:
		return fmt.Errorf("trust-probe reply exceeds %d bytes", trustProbeMaxReply)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode trust-probe reply: %w", err)
	}
	return nil
}

// doctorSigner is the signer the trust-pool row asks about: the run's
// --signer-* providers other than keyless Fulcio, the signers they loaded and
// the load error, whether Fulcio was named too, and the Fulcio URL when it is
// not the platform's own.
type doctorSigner struct {
	providers      map[string]struct{}
	keyless        bool
	externalFulcio string
	signers        []cryptoutil.Signer
	err            error
}

// trustPoolUnaskable is why doctor cannot ask the platform's trust pool with
// this session and upload target, "" when it can. Checked before any key is
// opened, so a row that would skip never fails on a key it would not use.
func trustPoolUnaskable(cred *auth.Credential, archivistaTarget, platformArchivista string) string {
	switch {
	case !sameEndpointDoctor(archivistaTarget, platformArchivista):
		return "the upload target is not the platform's own Archivista, whose tenant trust pool this row reads"
	case cred == nil || cred.Token == "" || cred.Expired() || cred.AuthMode == auth.AuthModeWorkflowOIDC:
		return "no session bearer to ask the platform with (see logged-in)"
	}
	return ""
}

// checkTrustPool reports whether the tenant's trust pool verifies the
// configured signer. FAIL CLOSED, as can-sign is: once doctor asks, an answer
// it could not get or read (UNKNOWN, an error, a platform without the probe)
// is a fail, never a pass, so report.ok holds only with a VERIFIED answer.
func checkTrustPool(ctx context.Context, report *DoctorReport, platformURL string, s doctorSigner, cred *auth.Credential, credErr error, archivistaTarget, platformArchivista string) {
	skip := func(why string) {
		report.add(DoctorCheck{Name: checkNameTrustPool, Status: doctorSkip, Detail: why})
	}
	trustSources := strings.TrimRight(auth.NormalizeURL(platformURL), "/") + trustSourcesPage
	switch {
	case len(s.providers) == 0 && !s.keyless:
		skip("no --signer-* flag given; pass the signer flags `cilock run` uses to check that signer against the tenant's trust pool")
		return
	case len(s.providers) == 0 && s.externalFulcio == "":
		skip("keyless signing by the platform's own Fulcio verifies by construction")
		return
	}
	// Another upload target is not this pool whatever the session is, so it
	// is decided first; then a store doctor could not read is not a confirmed
	// absent session: fail, never skip, so report.ok cannot hold without an
	// answer.
	if !sameEndpointDoctor(archivistaTarget, platformArchivista) {
		skip(trustPoolUnaskable(cred, archivistaTarget, platformArchivista))
		return
	}
	if credErr != nil {
		report.add(DoctorCheck{Name: checkNameTrustPool, Status: doctorFail, Detail: "could not read the credential store to ask the platform: " + credErr.Error()})
		return
	}
	// Whether the platform's pool governs these uploads at all comes before
	// anything about the signer: another upload target, or no session to ask
	// with, is a skip whatever the signer is.
	if why := trustPoolUnaskable(cred, archivistaTarget, platformArchivista); why != "" {
		skip(why)
		return
	}
	switch {
	case s.externalFulcio != "":
		// Only the platform's own Fulcio verifies by construction; another
		// one's CA is a trust source like any other, and doctor cannot sign a
		// probe with it without running its login.
		report.add(DoctorCheck{
			Name: checkNameTrustPool, Status: doctorFail,
			Detail: "doctor cannot check signing by a Fulcio other than the platform's own (--signer-fulcio-url) against the tenant's trust pool",
			Hint:   "a tenant admin adds that Fulcio's root CA as a trust source (kind FULCIO_ROOT) at " + trustSources + "; or sign with the platform's own Fulcio",
		})
		return
	case s.err != nil:
		report.add(DoctorCheck{Name: checkNameTrustPool, Status: doctorFail, Detail: "could not load the signer: " + s.err.Error()})
		return
	}
	state, env, err := doctorTrustProbe(ctx, platformArchivista, cred.Token, s.signers)
	switch {
	case err != nil:
		report.add(DoctorCheck{
			Name: checkNameTrustPool, Status: doctorFail,
			Detail: "could not check the signer against the tenant's trust pool: " + err.Error(),
			Hint:   "confirm the platform is reachable; a platform older than this cilock has no trust probe, and the run's uploads may still read REJECTED",
		})
	case state == archivista.UploadTrustVerified:
		report.add(DoctorCheck{Name: checkNameTrustPool, Status: doctorPass, Detail: "the tenant's trust pool verifies this signer"})
	case state == archivista.UploadTrustRejected:
		add := trustSourcesToAdd(env)
		what := "the signer's public key or the CA that issued its certificate"
		if len(add) > 0 {
			what = strings.Join(add, " and ")
		}
		hint := fmt.Sprintf("a tenant admin adds %s as a trust source at %s (or the createTrustSource mutation, kind GENERIC_PEM)",
			what, trustSources)
		if _, debug := s.providers[signerProviderDebug]; debug {
			// The debug signer makes a fresh key on every run: the key doctor
			// signed with is gone, and enrolling it fixes nothing.
			hint = "the debug signer makes a new key every run, so no trust source can admit it; sign with a persistent key (--signer-file-key-path, KMS) and add that key or its CA as a trust source at " + trustSources
		}
		report.add(DoctorCheck{
			Name: checkNameTrustPool, Status: doctorFail,
			Detail: "the tenant's trust pool rejects the probe this signer signed: an envelope that carries no other trusted signature will read REJECTED",
			Hint:   hint,
		})
	default:
		report.add(DoctorCheck{
			Name: checkNameTrustPool, Status: doctorFail,
			Detail: "the platform could not check the signer against the tenant's trust pool (UNKNOWN)",
			Hint:   "retry; if it persists, the tenant's trust sources could not be read",
		})
	}
}

// sameEndpointDoctor reports whether two Archivista URLs are the same
// endpoint: scheme, host, path and query. Same origin is not enough here: a second
// Archivista under another path on the platform's host is another tenant
// pool, and the probe asks the platform's own.
func sameEndpointDoctor(a, b string) bool {
	if !sameOriginDoctor(a, b) {
		return false
	}
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	return errA == nil && errB == nil && strings.TrimRight(ua.EscapedPath(), "/") == strings.TrimRight(ub.EscapedPath(), "/") &&
		ua.RawQuery == ub.RawQuery
}

// checkLocalTrustPool is the CLI's trust-pool row: the signer the run's
// --signer-* flags name, and the stored session of the uid doctor runs as. A
// keyless signer is never loaded (it verifies by construction, and loading it
// would exchange the session for a signing token); any other provider named
// beside it still is.
func checkLocalTrustPool(cmd *cobra.Command, report *DoctorReport, platformURL, archivistaServer string, so options.SignerOptions, ko options.KMSSignerProviderOptions) {
	resolved := platformURL
	if resolved == "" {
		resolved = platformconfig.DefaultPlatformURL
	}
	pc := platformconfig.Derive(resolved)
	target := archivistaServer
	if target == "" {
		target = pc.Archivista
	}
	s := doctorSignerFromFlags(cmd, pc.Fulcio)
	// The store is read only when the row can ask: a signer is named and the
	// upload target is the platform's own Archivista.
	var cred *auth.Credential
	var credErr error
	if (len(s.providers) > 0 || s.keyless) && sameEndpointDoctor(target, pc.Archivista) {
		cred, credErr = doctorStoredCredential(resolved)
	}
	if len(s.providers) > 0 && s.externalFulcio == "" && credErr == nil && trustPoolUnaskable(cred, target, pc.Archivista) == "" {
		s.signers, s.err = loadSigners(cmd.Context(), so, ko, s.providers)
	}
	checkTrustPool(cmd.Context(), report, resolved, s, cred, credErr, target, pc.Archivista)
}

// doctorSignerFromFlags is the signer the --signer-* flags name, with keyless
// Fulcio split out and, when --signer-fulcio-url names an endpoint other than
// platformFulcio, that URL kept (never printed) as a foreign Fulcio.
func doctorSignerFromFlags(cmd *cobra.Command, platformFulcio string) doctorSigner {
	s := doctorSigner{providers: providersFromFlags("signer", cmd.Flags())}
	if _, ok := s.providers[signerProviderFulcio]; !ok {
		return s
	}
	s.keyless = true
	delete(s.providers, signerProviderFulcio)
	if f := cmd.Flags().Lookup("signer-fulcio-url"); f != nil && f.Changed && !sameEndpointDoctor(f.Value.String(), platformFulcio) {
		s.externalFulcio = f.Value.String()
	}
	return s
}

// doctorStoredCredential is the stored session for platformURL, expired ones
// included, or the error reading the store.
func doctorStoredCredential(platformURL string) (*auth.Credential, error) {
	rc, err := doctorResolveCredential(platformURL, auth.IncludingExpired)
	if err != nil || rc == nil {
		return nil, err
	}
	return rc.Credential, nil
}
