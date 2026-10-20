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

// Package jfrogevd deploys cilock envelopes to JFrog's Evidence service, on
// the manifest.json of the image they are about. Design:
// docs/design/cilock-oci-attach.md, 8d.5 to 8d.7.
//
// JFrog looks a signature's keyid up as the alias of a trusted public key.
// An alias it does not have is a 400 "not found", and an empty keyid is
// stored unverified, so attach checks the alias first and refuses to send
// either.
package jfrogevd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/ociattach"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle"
	"github.com/google/go-containerregistry/pkg/name"
)

// maxBody caps any response read, and an evidence file downloaded for
// --replace, at fetch's bundle cap.
const maxBody = 64 << 20

// Client reaches one JFrog Platform.
type Client struct {
	URL   string // platform base, e.g. https://acme.jfrog.io
	Token string // access token, sent as a bearer token
	HTTP  *http.Client
	// RegistryHosts are the docker hosts, besides URL's own, that the token
	// may be sent to when resolving an image: the subdomain method's
	// <repo>.acme.example or acme-<repo>.jfrog.io. An image on any other
	// host is refused before a request is made, so a reference cannot aim
	// the token at a registry the caller did not name.
	RegistryHosts []string
}

// Options are attach's JFrog choices.
type Options struct {
	Alias   string // trusted-key alias to put in the keyid; empty: the envelope's own keyid
	Replace bool
	Bundle  bool // post 8a's Sigstore bundle instead of the DSSE envelope
	// TrustBundle lets the bundle omit an intermediate it holds byte for
	// byte (ocibundle.FromEnvelopeWith). Read only with Bundle.
	TrustBundle *ocibundle.TrustBundle
}

// Result is one subject's outcome.
type Result struct {
	Subject  string `json:"subject"`
	Alias    string `json:"alias"`
	Verified bool   `json:"verified"`
	Name     string `json:"name,omitempty"`
}

// http is the client every request goes through. It never follows a redirect
// off the request's own origin: the host checks above decide where the token
// may go, and net/http would otherwise resend Authorization to the same name
// on another port or scheme, or to any subdomain, that a 30x names. A caller's
// own redirect policy still runs, after this one.
func (c Client) http() *http.Client {
	hc := http.Client{Timeout: 2 * time.Minute}
	if c.HTTP != nil {
		hc = *c.HTTP
	}
	next := hc.CheckRedirect
	hc.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := config.SameOriginRedirect(req, via); err != nil {
			return err
		}
		if next != nil {
			return next(req, via)
		}
		return nil
	}
	return &hc
}

// errorBody is JFrog's ErrorResponse.
type errorBody struct {
	Errors []struct {
		Message string `json:"message"`
	} `json:"errors"`
}

// StatusError is a JFrog answer other than success. The token is never in it.
type StatusError struct {
	Method, Path string
	Status       int
	Message      string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("JFrog %s %s: %d %s", e.Method, e.Path, e.Status, e.Message)
}

// do sends one request and returns the response headers and body, read in
// full under maxBody and closed here. A status outside ok is a *StatusError.
func (c Client) do(ctx context.Context, method, path, ctype string, body []byte, ok ...int) (http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(c.URL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("JFrog %s %s: %w", method, path, redact(err, c.Token))
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) > maxBody {
		return nil, nil, fmt.Errorf("JFrog %s %s: response over %d bytes", method, path, maxBody)
	}
	for _, s := range ok {
		if resp.StatusCode == s {
			return resp.Header, b, nil
		}
	}
	msg := strings.TrimSpace(string(b))
	var eb errorBody
	if json.Unmarshal(b, &eb) == nil && len(eb.Errors) > 0 {
		var ms []string
		for _, e := range eb.Errors {
			ms = append(ms, e.Message)
		}
		msg = strings.Join(ms, "; ")
	}
	if len(msg) > 300 {
		msg = msg[:300]
	}
	return resp.Header, b, &StatusError{Method: method, Path: path, Status: resp.StatusCode, Message: msg}
}

func redact(err error, token string) error {
	if token == "" || !strings.Contains(err.Error(), token) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), token, "[redacted]"))
}

func statusOf(err error) int {
	var se *StatusError
	if errors.As(err, &se) {
		return se.Status
	}
	return 0
}

var repoKeyRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// Subjects resolves d to the repository paths of its manifest file, the way
// `jf evd create` does (jfrog-cli-evidence evidence/create/resolvers): the
// docker API names the repository key in X-Artifactory-Docker-Registry, and
// AQL finds the manifest file with that sha256.
//
// Unlike jf, it sends the token only to a host the caller named, and keeps
// only manifest files of exactly this image: AQL's match is a prefix, so
// "app*" alone would also take app-backup/ or app/sub/ holding the same
// digest, and attach (and --replace) would act on them.
func (c Client) Subjects(ctx context.Context, d name.Digest) ([]string, error) {
	base, err := url.Parse(c.URL)
	if err != nil {
		return nil, err
	}
	if !c.registryTrusted(base, d.Context().RegistryStr()) {
		return nil, fmt.Errorf("resolve %s in JFrog: %s is neither the JFrog platform host %q nor a registry host passed with --jfrog-registry, so the JFrog token is not sent to it",
			d, d.Context().RegistryStr(), base.Host)
	}
	hex := strings.TrimPrefix(d.DigestStr(), "sha256:")
	head := Client{URL: base.Scheme + "://" + d.Context().RegistryStr(), Token: c.Token, HTTP: c.HTTP}
	hdr, _, err := head.do(ctx, http.MethodHead, "/v2/"+d.RepositoryStr()+"/manifests/"+d.DigestStr(), "", nil, http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("resolve %s in JFrog: %w", d, err)
	}
	repo := hdr.Get("X-Artifactory-Docker-Registry")
	if !repoKeyRE.MatchString(repo) {
		return nil, fmt.Errorf("resolve %s in JFrog: the registry did not name an Artifactory repository (X-Artifactory-Docker-Registry %q); is this an Artifactory docker endpoint?", d, repo)
	}
	path, err := imagePath(d.RepositoryStr(), repo, normHost(d.Context().RegistryStr(), base.Scheme) == normHost(base.Host, base.Scheme))
	if err != nil {
		return nil, fmt.Errorf("resolve %s in JFrog: %w", d, err)
	}
	q := fmt.Sprintf(`items.find({"repo":%q,"path":{"$match":%q},"sha256":%q})`, repo, path+"/*", hex)
	_, b, err := c.do(ctx, http.MethodPost, "/artifactory/api/search/aql", "text/plain", []byte(q), http.StatusOK)
	if err != nil {
		return nil, fmt.Errorf("resolve %s in JFrog: %w", d, err)
	}
	var res struct {
		Results []struct{ Repo, Path, Name string } `json:"results"`
	}
	if err := json.Unmarshal(b, &res); err != nil {
		return nil, fmt.Errorf("resolve %s in JFrog: AQL answer: %w", d, err)
	}
	var out []string
	for _, r := range res.Results {
		if r.Repo == repo && ofImage(r.Path, path) && (r.Name == "manifest.json" || r.Name == "list.manifest.json") {
			out = append(out, r.Repo+"/"+r.Path+"/"+r.Name)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("resolve %s in JFrog: AQL %s found no manifest.json with that sha256", d, q)
	}
	return out, nil
}

// imagePath is the image's folder inside Artifactory repository repo. On the
// platform host (the repository path method) the reference names the
// repository first, <host>/<repo>/<image>, and that segment is removed. On a
// subdomain host the reference is the image alone, even when its first
// segment happens to equal the repository key, so nothing is removed.
func imagePath(repository, repo string, pathMethod bool) (string, error) {
	if !pathMethod {
		return repository, nil
	}
	p, ok := strings.CutPrefix(repository, repo+"/")
	if !ok || p == "" {
		return "", fmt.Errorf("on the platform host the image %q should begin with its repository %q (repository path method)", repository, repo)
	}
	return p, nil
}

// ofImage reports whether an Artifactory folder holds a manifest of image
// itself: image/<tag> or image/sha256:<hex>, one segment below the image and
// no deeper, where another image's folders begin.
func ofImage(folder, image string) bool {
	rest, ok := strings.CutPrefix(folder, image+"/")
	return ok && rest != "" && !strings.Contains(rest, "/")
}

// registryTrusted reports whether host is the platform's own or one the
// caller named in RegistryHosts. Hosts compare without case and without the
// scheme's default port.
func (c Client) registryTrusted(base *url.URL, host string) bool {
	want := normHost(host, base.Scheme)
	if want == "" {
		return false
	}
	if want == normHost(base.Host, base.Scheme) {
		return true
	}
	for _, h := range c.RegistryHosts {
		if normHost(h, base.Scheme) == want {
			return true
		}
	}
	return false
}

func normHost(h, scheme string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	switch scheme {
	case "https":
		return strings.TrimSuffix(h, ":443")
	case "http":
		return strings.TrimSuffix(h, ":80")
	}
	return h
}

// trustedKeys lists the platform's trusted keys by alias. listed is false
// when the token may not read the list; the deploy then decides.
func (c Client) trustedKeys(ctx context.Context) (keys map[string]string, listed bool, err error) {
	_, b, err := c.do(ctx, http.MethodGet, "/artifactory/api/security/keys/trusted", "", nil, http.StatusOK)
	if s := statusOf(err); s == http.StatusForbidden || s == http.StatusNotFound {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var res struct {
		Keys []struct{ Alias, Type string } `json:"keys"`
	}
	if err := json.Unmarshal(b, &res); err != nil {
		return nil, false, fmt.Errorf("JFrog trusted keys: %w", err)
	}
	keys = map[string]string{}
	for _, k := range res.Keys {
		keys[k.Alias] = k.Type
	}
	return keys, true, nil
}

// RegisterKey uploads a PEM public key as a trusted key under alias. The body
// field is "key", as JFrog's own client sends it (jfrog-client-go
// artifactory/services/trustedkeys.go); the docs page shows "public_key".
func (c Client) RegisterKey(ctx context.Context, alias, pem string) error {
	if err := checkAlias(alias); err != nil {
		return err
	}
	body, err := json.Marshal(map[string]string{"alias": alias, "key": pem})
	if err != nil {
		return err
	}
	_, _, err = c.do(ctx, http.MethodPost, "/artifactory/api/security/keys/trusted", "application/json", body, http.StatusOK, http.StatusCreated)
	return err
}

func checkAlias(alias string) error {
	switch {
	case alias == "":
		return errors.New("the signature has no keyid, and JFrog stores evidence with no keyid unverified; pass --jfrog-key-alias")
	case strings.Contains(alias, ";"):
		return fmt.Errorf("alias %q contains ';', which JFrog reads as an algorithm suffix", alias)
	}
	return nil
}

// RegisterHint is the command that registers the key attach looked for.
func RegisterHint(alias string) string {
	return fmt.Sprintf("register it with: cilock attach jfrog-key register --jfrog-url <url> --public-key <pem> --alias %q", alias)
}

// createResponse is the part of EvidenceView attach reads.
type createResponse struct {
	Repository string `json:"repository"`
	Path       string `json:"path"`
	Name       string `json:"name"`
	URI        string `json:"uri"`
	Verified   bool   `json:"verified"`
	Signatures []struct {
		Sig string `json:"sig"`
	} `json:"signatures"`
}

func subjectPath(subject string) string {
	parts := strings.Split(subject, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// Attach deploys env as evidence on every subject d resolves to, and with
// Replace removes that subject's VSAs signed strictly before env's, ending
// with env as the one current verdict or failing (8d.11). Like the
// registry routes it only adds on its own account: a record it wrote that is
// unverified is left and reported.
func Attach(ctx context.Context, c Client, d name.Digest, env dsse.Envelope, o Options) ([]Result, error) {
	predicateType, err := ociattach.CheckEnvelope(env, d)
	if err != nil {
		return nil, err
	}
	if len(env.Signatures) != 1 {
		return nil, fmt.Errorf("the envelope has %d signatures; jfrog-evidence names one trusted key per record", len(env.Signatures))
	}
	var mine ociattach.VerdictTime
	if o.Replace {
		if mine, err = ociattach.MineTime(env, predicateType); err != nil {
			return nil, err // already says --replace
		}
	}
	alias, body, err := c.deployPlan(ctx, env, o)
	if err != nil {
		return nil, err
	}
	subjects, err := c.Subjects(ctx, d)
	if err != nil {
		return nil, err
	}
	sig := base64.StdEncoding.EncodeToString(env.Signatures[0].Signature)
	// A DSSE record is deployed verified or not at all (deploy's
	// wantVerified); a bundle is never verified by alias.
	if err := c.refuseStale(ctx, d, subjects, sig, mine, predicateType, o.Replace, !o.Bundle); err != nil {
		return nil, err
	}
	var out []Result
	var failed error
	for _, s := range subjects {
		r, err := c.deploy(ctx, s, body, sig, alias, !o.Bundle)
		if err == nil && o.Replace {
			err = c.prune(ctx, d, s, sig, mine, predicateType, r.Verified)
		}
		if err != nil {
			if failed == nil {
				failed = fmt.Errorf("%s: %w", s, err)
			}
			continue
		}
		out = append(out, r)
	}
	return out, failed
}

// deployPlan picks the alias, checks it against the trusted keys, and builds
// the body to post.
func (c Client) deployPlan(ctx context.Context, env dsse.Envelope, o Options) (string, []byte, error) {
	alias := o.Alias
	if alias == "" {
		alias = env.Signatures[0].KeyID
	}
	if o.Bundle {
		// A bundle is not verified by alias (8d.5) and carries no keyid field
		// JFrog reads, so a keyless envelope with no keyid is fine here.
		body, err := deployBody(env, alias, &ocibundle.Options{TrustBundle: o.TrustBundle})
		return alias, body, err
	}
	if err := checkAlias(alias); err != nil {
		return "", nil, err
	}
	keys, listed, err := c.trustedKeys(ctx)
	if err != nil {
		return "", nil, err
	}
	isRSA, err := signedWithRSA(env.Signatures[0], keys, listed, alias)
	if err != nil {
		return "", nil, err
	}
	keyid := alias
	if isRSA {
		// cilock signs RSA with PSS, and JFrog reads a bare alias as RS256:
		// "keyid": "{public_key_name};PS256" (JFrog, Create Evidence Using
		// REST APIs).
		keyid += ";PS256"
	}
	body, err := deployBody(env, keyid, nil)
	return alias, body, err
}

// signedWithRSA decides whether sig was made with an RSA key, which JFrog
// must be told is PSS. The trusted key's listed type decides when the token
// may read the list; otherwise the signature itself does: its certificate's
// key, or, with none, its shape. An ECDSA signature is a DER SEQUENCE of two
// INTEGERs that fills it exactly; an RSA one is as long as its modulus. A
// signature that is neither is refused rather than sent with a guess, since a
// wrong guess stores a record JFrog cannot verify.
func signedWithRSA(sig dsse.Signature, keys map[string]string, listed bool, alias string) (bool, error) {
	if listed {
		kt, ok := keys[alias]
		if !ok {
			return false, fmt.Errorf("JFrog has no trusted key with alias %q, so it would refuse this evidence; %s", alias, RegisterHint(alias))
		}
		return strings.Contains(strings.ToLower(kt), "rsa"), nil
	}
	if len(sig.Certificate) > 0 {
		blk, _ := pem.Decode(sig.Certificate)
		if blk == nil {
			return false, errors.New("the signature's certificate is not PEM")
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return false, fmt.Errorf("the signature's certificate: %w", err)
		}
		_, isRSA := cert.PublicKey.(*rsa.PublicKey)
		return isRSA, nil
	}
	var ec struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(sig.Signature, &ec); err == nil && len(rest) == 0 {
		return false, nil
	}
	switch len(sig.Signature) {
	case 256, 384, 512:
		return true, nil
	case ed25519.SignatureSize:
		return false, nil
	}
	return false, fmt.Errorf("JFrog would not list its trusted keys to this token, and cilock cannot tell from the %d-byte signature which algorithm made it; let the token read the trusted keys, or sign with a certificate", len(sig.Signature))
}

// deployBody is the DSSE shape deployEvidence documents, payload, payloadType
// and keyid+sig only, or 8a's bundle. The keyid is outside what the DSSE
// signature covers, so setting it leaves the signature valid. A non-nil
// bundle selects the bundle, converted with those options.
func deployBody(env dsse.Envelope, keyid string, bundle *ocibundle.Options) ([]byte, error) {
	if bundle != nil {
		return ocibundle.FromEnvelopeWith(env, *bundle)
	}
	return json.Marshal(map[string]any{
		"payload":     base64.StdEncoding.EncodeToString(env.Payload),
		"payloadType": env.PayloadType,
		"signatures":  []map[string]string{{"keyid": keyid, "sig": base64.StdEncoding.EncodeToString(env.Signatures[0].Signature)}},
	})
}

// deploy posts body to subject. With wantVerified, a record JFrog stored but
// did not verify is an error; a bundle is never verified by alias, so it is not.
func (c Client) deploy(ctx context.Context, subject string, body []byte, sig, alias string, wantVerified bool) (Result, error) {
	_, b, err := c.do(ctx, http.MethodPost, "/evidence/api/v1/subject/"+subjectPath(subject), "application/json", body, http.StatusOK, http.StatusCreated)
	switch s := statusOf(err); {
	case s == http.StatusConflict:
		return c.alreadyThere(ctx, subject, sig, alias, wantVerified, err)
	case s == http.StatusBadRequest && strings.Contains(strings.ToLower(err.Error()), "not found"):
		return Result{}, fmt.Errorf("%w (JFrog answers this when the keyid %q is not a trusted key alias; %s)", err, alias, RegisterHint(alias))
	case s == http.StatusForbidden:
		return Result{}, fmt.Errorf("%w (deploying evidence needs Read and Annotate on the repository)", err)
	case err != nil:
		return Result{}, err
	}
	var cr createResponse
	if err := json.Unmarshal(b, &cr); err != nil {
		return Result{}, fmt.Errorf("JFrog create answer: %w", err)
	}
	r := Result{Subject: subject, Alias: alias, Verified: cr.Verified, Name: cr.Name}
	if !cr.Verified && wantVerified {
		return r, fmt.Errorf("JFrog stored the evidence as %s but did not verify it against trusted key %q; it is left in place", cr.Name, alias)
	}
	return r, nil
}

// alreadyThere turns a 409 into success only when the subject lists a record
// carrying this signature.
func (c Client) alreadyThere(ctx context.Context, subject, sig, alias string, wantVerified bool, conflict error) (Result, error) {
	recs, err := c.list(ctx, subject)
	if err != nil {
		return Result{}, fmt.Errorf("%w; and listing to check it: %w", conflict, err)
	}
	for _, r := range recs {
		for _, s := range r.Signatures {
			if s.Sig == sig {
				res := Result{Subject: subject, Alias: alias, Verified: r.Verified, Name: r.Name}
				if !r.Verified && wantVerified {
					return res, fmt.Errorf("JFrog already holds this evidence as %s, unverified", r.Name)
				}
				return res, nil
			}
		}
	}
	return Result{}, fmt.Errorf("%w, and no record on %s carries this signature", conflict, subject)
}

func (c Client) list(ctx context.Context, subject string) ([]createResponse, error) {
	_, b, err := c.do(ctx, http.MethodGet, "/evidence/api/v1/subject/"+subjectPath(subject)+"?include=signatures", "", nil, http.StatusOK)
	if err != nil {
		return nil, err
	}
	var res struct {
		Evidence []createResponse `json:"evidence"`
	}
	if err := json.Unmarshal(b, &res); err != nil {
		return nil, fmt.Errorf("JFrog evidence list: %w", err)
	}
	return res.Evidence, nil
}

// ErrNotSole marks a --replace that would leave, or found, a second current
// verdict: a record this one neither supersedes nor is superseded by, with
// an equal or unorderable signed time (8d.11).
var ErrNotSole = errors.New("--replace: another current verdict is attached")

// counts reports whether r is a verdict a --replace answers to: any record,
// unless mine will be verified and r is not (8d.6).
func counts(r createResponse, mineVerified bool) bool { return r.Verified || !mineVerified }

func (c Client) remove(ctx context.Context, r createResponse) error {
	_, _, err := c.do(ctx, http.MethodDelete, "/evidence/api/v1/evidence/"+subjectPath(r.Repository+"/"+r.Path+"/"+r.Name), "", nil, http.StatusNoContent, http.StatusOK, http.StatusNotFound)
	return err
}

// settle is prune's decision on one record r other than mine. It deletes r
// when mine supersedes it, returns newer (r's name and signed time) when r
// supersedes mine and counts, and an error when r stays and is reported.
func (c Client) settle(ctx context.Context, d name.Digest, r createResponse, mine ociattach.VerdictTime, predicateType string, mineVerified bool) (newer string, err error) {
	t, ok, err := c.signedTimeOf(ctx, d, r, predicateType)
	switch {
	case err != nil && !counts(r, mineVerified):
		return "", nil // not a verdict this one answers to (8d.6): unread, it hides none
	case err != nil || !ok:
		return "", err
	case mine.Supersedes(t) && r.Verified && !mineVerified:
		return "", fmt.Errorf("%s is verified by JFrog and this evidence is not, so it does not replace it", r.Name)
	case mine.Supersedes(t):
		return "", c.remove(ctx, r)
	case !counts(r, mineVerified):
		return "", nil
	case t.Supersedes(mine):
		return fmt.Sprintf("%s, signed at %s", r.Name, t.Time().Format(time.RFC3339)), nil
	}
	return "", fmt.Errorf("%w: %s, signed at %s, and this evidence do not supersede one another", ErrNotSole, r.Name, t.Time().Format(time.RFC3339))
}

// prune is the read after the write (8d.11 rule 2). JFrog has no conditional
// write, so after deploying it lists the subject once more and settles it:
// older VSAs about d that mine supersedes are deleted (8c rule 3, 8e); a
// newer one means a concurrent run won, so mine is deleted and the run is
// stale; mine missing, a record neither supersedes, or one it cannot read
// fails the run. Exit 0 means this listing held exactly one counted VSA of
// predicateType: mine.
//
// JFrog separates writing evidence (Annotate) from trusting it (a registered
// key), which 8c's registry has no equivalent of: so a record JFrog verified
// is never deleted on account of mine when JFrog did not verify mine. It
// stays and is reported, and leaving it can only keep a verdict, never drop one.
func (c Client) prune(ctx context.Context, d name.Digest, subject, sig string, mine ociattach.VerdictTime, predicateType string, mineVerified bool) error {
	recs, err := c.list(ctx, subject)
	if err != nil {
		return fmt.Errorf("--replace: %w", err)
	}
	var own *createResponse
	var newer string
	var left []string
	var first error
	for i, r := range recs {
		if hasSig(r, sig) {
			own = &recs[i]
			continue
		}
		n, err := c.settle(ctx, d, r, mine, predicateType, mineVerified)
		if n != "" {
			newer = n
		}
		if err != nil {
			left = append(left, r.Name)
			if first == nil {
				first = err
			}
		}
	}
	switch {
	case newer != "" && own == nil:
		return fmt.Errorf("%w: %s now holds %s, and this evidence is no longer listed", ociattach.ErrStaleVerdict, subject, newer)
	case newer != "":
		// A newer verdict landed while this one was written. Rule 3 deletes a
		// VSA a listed newer one supersedes, and mine now is one.
		if err := c.remove(ctx, *own); err != nil {
			return fmt.Errorf("%w: %s now holds %s, and removing this evidence (%s) failed, so both are attached: %w", ociattach.ErrStaleVerdict, subject, newer, own.Name, err)
		}
		return fmt.Errorf("%w: %s now holds %s, written while this one was; this one (%s) was removed", ociattach.ErrStaleVerdict, subject, newer, own.Name)
	case own == nil:
		return fmt.Errorf("--replace: the evidence was deployed, but %s no longer lists it", subject)
	case len(left) > 0:
		return fmt.Errorf("--replace: the evidence is attached, but %d other record(s) %v were not removed: %w", len(left), left, first)
	}
	return nil
}

// refuseStale, for a replace, fails before anything is deployed when any
// subject already holds a VSA about d of predicateType that mine does not
// supersede (8d.11 rule 1): a newer one is ErrStaleVerdict, an equal or
// unorderable one ErrNotSole. A record it cannot read refuses too: unread, it
// might be the newer verdict.
//
// When mine will be verified, a record JFrog did not verify does not block
// (counts): anyone with Annotate can deploy one, signed by any key and dated
// just ahead, and would otherwise keep a verified FAILED from ever being written.
func (c Client) refuseStale(ctx context.Context, d name.Digest, subjects []string, sig string, mine ociattach.VerdictTime, predicateType string, replace, mineVerified bool) error {
	if !replace {
		return nil
	}
	for _, s := range subjects {
		recs, err := c.list(ctx, s)
		if err != nil {
			return fmt.Errorf("--replace: %s: %w", s, err)
		}
		for _, r := range recs {
			if hasSig(r, sig) || !counts(r, mineVerified) {
				continue
			}
			t, ok, err := c.signedTimeOf(ctx, d, r, predicateType)
			switch {
			case err != nil:
				return fmt.Errorf("--replace: %s holds %s, which cannot be read, so it may be a newer verdict; nothing was written: %w", s, r.Name, err)
			case !ok:
			case t.Supersedes(mine):
				return fmt.Errorf("%w: %s holds %s, signed at %s", ociattach.ErrStaleVerdict, s, r.Name, t.Time().Format(time.RFC3339))
			case !mine.Supersedes(t):
				return fmt.Errorf("%w: %s holds %s, signed at %s, which this verdict does not supersede; nothing was written", ErrNotSole, s, r.Name, t.Time().Format(time.RFC3339))
			}
		}
	}
	return nil
}

func hasSig(r createResponse, sig string) bool {
	for _, s := range r.Signatures {
		if s.Sig == sig {
			return true
		}
	}
	return false
}

// evidenceEnvelope reads an evidence file in either shape attach deploys: a
// Sigstore bundle (--jfrog-sigstore-bundle), whose envelope sits under
// dsseEnvelope, or the bare DSSE envelope. ok is false for anything else.
func evidenceEnvelope(b []byte) (dsse.Envelope, bool) {
	var probe struct {
		DSSE json.RawMessage `json:"dsseEnvelope"`
	}
	if json.Unmarshal(b, &probe) == nil && len(probe.DSSE) > 0 {
		env, err := ocibundle.ToEnvelope(b)
		return env, err == nil
	}
	var env dsse.Envelope
	if err := json.Unmarshal(b, &env); err != nil || len(env.Payload) == 0 {
		return dsse.Envelope{}, false
	}
	return env, true
}

// signedTimeOf downloads a record's evidence file and reads its signed
// timeVerified. ok is false only for a record that is verifiably not one to
// order: an in-toto statement of another predicate type. Anything else it
// cannot read, parse, or tie to d is an error, never "not newer" (8d.11).
func (c Client) signedTimeOf(ctx context.Context, d name.Digest, r createResponse, predicateType string) (ociattach.VerdictTime, bool, error) {
	if r.URI == "" {
		return ociattach.VerdictTime{}, false, fmt.Errorf("record %s has no uri to read it from", r.Name)
	}
	_, b, err := c.do(ctx, http.MethodGet, "/artifactory/"+subjectPath(r.URI), "", nil, http.StatusOK)
	if err != nil {
		return ociattach.VerdictTime{}, false, err
	}
	env, ok := evidenceEnvelope(b)
	if !ok {
		return ociattach.VerdictTime{}, false, fmt.Errorf("record %s is neither a DSSE envelope nor a Sigstore bundle", r.Name)
	}
	var st struct {
		PredicateType string `json:"predicateType"`
	}
	if err := json.Unmarshal(env.Payload, &st); err != nil || st.PredicateType == "" {
		return ociattach.VerdictTime{}, false, fmt.Errorf("record %s does not carry an in-toto statement with a predicateType", r.Name)
	}
	if st.PredicateType != predicateType {
		return ociattach.VerdictTime{}, false, nil // another kind of evidence: not a verdict to order
	}
	if _, err := ociattach.CheckEnvelope(env, d); err != nil {
		return ociattach.VerdictTime{}, false, fmt.Errorf("record %s: %w", r.Name, err)
	}
	t, err := ociattach.SignedTime(env, predicateType)
	if err != nil {
		return ociattach.VerdictTime{}, false, fmt.Errorf("record %s: %w", r.Name, err)
	}
	return t, true, nil
}
