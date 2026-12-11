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

package workspacenode

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/workspacelink"
	"github.com/aflock-ai/rookery/cilock/internal/workspacelink/quiclink"
)

// ReflectorPort is the platform's STUN reflector port (C6E-D7).
const ReflectorPort = "3478"

const (
	minBackoff = time.Second
	maxBackoff = time.Minute
	// jwksMaxAge is the JWKS route's own Cache-Control max-age.
	jwksMaxAge = 5 * time.Minute
	// jwksMinReread spaces every JWKS read.
	jwksMinReread = 30 * time.Second
)

// Role is the node role's compute loop for one workspace. Step, Run and
// Results are the link's verbs (workspacelink.Node); nil refuses that verb,
// so a Role without Run serves the link and receives objects but runs
// nothing.
type Role struct {
	Poller    Poller
	Reflector string // host:port of the platform's reflector
	Dir       string // the role's own directory: the used-grant log, and the checkout unless RepoDir names one
	RepoDir   string // the checkout; a box runner's must be one the agent's box can read (C6H-D2)
	Step      workspacelink.StepFunc
	Run       workspacelink.RunFunc
	Results   workspacelink.ResultsFunc
	Logf      func(format string, args ...any)

	// pulled replaces Puncher.Pulled in tests, which cannot reach a public
	// agent endpoint on loopback.
	pulled func(ctx context.Context, p *quiclink.Puncher, token string) error
}

func (r *Role) logf(format string, args ...any) {
	if r.Logf != nil {
		r.Logf(format, args...)
	}
}

// Serve binds the link socket, reflects it, and polls for grants until ctx
// ends or the link server stops. The socket's public endpoint is read once:
// the QUIC transport owns every read on it from then on, and an EC2 public
// address maps the port one to one for the instance's life (c6f.md C6F-D3).
func (r *Role) Serve(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return err
	}
	defer func() { _ = pc.Close() }()
	ep, err := r.reflect(ctx, pc)
	if err != nil {
		return err
	}
	id, err := quiclink.NewIdentity()
	if err != nil {
		return err
	}
	node, err := r.node(ctx, id.Digest)
	if err != nil {
		return err
	}
	p := &quiclink.Puncher{PC: pc, Node: node}
	served := make(chan error, 1)
	go func() { served <- p.Serve(ctx, id); cancel() }()
	r.logf("workspace %s: serving the link at %s, link key %s", r.Poller.WorkspaceID, ep, id.Digest)
	r.poll(ctx, p, ep, id.Digest)
	cancel()
	err = <-served
	// The listener's own end cancels ctx too, so only the caller's context
	// says whether this was a requested stop. Anything else is a failure, a
	// listener that returned nil included, so the unit restarts.
	if parent.Err() != nil {
		return nil
	}
	if err == nil {
		err = errors.New("the link server stopped")
	}
	return fmt.Errorf("workspacenode: %w", err)
}

// reflect asks the reflector for pc's public endpoint, again with backoff
// until it answers: the node boots before its network is always up.
func (r *Role) reflect(ctx context.Context, pc net.PacketConn) (netip.AddrPort, error) {
	for wait := minBackoff; ; wait = next(wait) {
		// Resolved on every attempt: DNS may not be up at boot, and the
		// reflector's address may move between attempts.
		server, err := net.ResolveUDPAddr("udp", r.Reflector)
		var ep netip.AddrPort
		if err == nil {
			ep, err = quiclink.Reflect(ctx, pc, server)
		}
		if err == nil {
			return ep, nil
		}
		r.logf("workspace %s: reflecting the link socket: %v; again in %s", r.Poller.WorkspaceID, err, wait)
		if !sleep(ctx, wait) {
			return netip.AddrPort{}, ctx.Err()
		}
	}
}

// node is the link's workspace end: a checkout under Dir (made on first
// use), the used-grant log beside it, and the platform's grant keys.
func (r *Role) node(ctx context.Context, linkDigest string) (*workspacelink.Node, error) {
	repo := r.RepoDir
	if repo == "" {
		repo = filepath.Join(r.Dir, "repo")
	}
	if err := os.MkdirAll(r.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := sharedCheckout(ctx, repo); err != nil {
		return nil, err
	}
	return &workspacelink.Node{
		WorkspaceID: r.Poller.WorkspaceID, NodeKeyDigest: linkDigest, RepoDir: repo,
		GrantLog: filepath.Join(r.Dir, "grants.log"), Verifier: &keyCache{fetch: r.jwks},
		Step: r.Step, Run: r.Run, Results: r.Results,
	}, nil
}

// poll long-polls until ctx ends: at once after an answer, with backoff
// after a failure, never faster than the platform's Retry-After.
func (r *Role) poll(ctx context.Context, p *quiclink.Puncher, ep netip.AddrPort, linkDigest string) {
	pulled := r.pulled
	if pulled == nil {
		pulled = func(ctx context.Context, p *quiclink.Puncher, token string) error { return p.Pulled(ctx, token) }
	}
	wait := minBackoff
	for ctx.Err() == nil {
		token, ok, err := r.Poller.Poll(ctx, ep, linkDigest)
		if err == nil {
			wait = minBackoff
			if ok {
				if perr := pulled(ctx, p, token); perr != nil {
					r.logf("workspace %s: a pulled grant was not punched for: %v", r.Poller.WorkspaceID, perr)
				}
			}
			continue
		}
		d := wait
		var ra *RetryAfter
		if errors.As(err, &ra) && ra.Wait > d {
			d = ra.Wait
		}
		r.logf("workspace %s: %v; polling again in %s", r.Poller.WorkspaceID, err, d)
		if !sleep(ctx, d) {
			return
		}
		wait = next(wait)
	}
}

func (r *Role) jwks(ctx context.Context) (workspacelink.KeySet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.Poller.PlatformURL+JWKSPath, nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.Poller.client().Do(req)
	if err != nil {
		return nil, transportErr(JWKSPath, err)
	}
	defer resp.Body.Close() //nolint:errcheck // best-effort cleanup
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("workspacenode: %s answered HTTP %d", JWKSPath, resp.StatusCode)
	}
	b, err := readCapped(resp)
	if err != nil {
		return nil, err
	}
	return workspacelink.ParseJWKS(b)
}

// keyCache verifies grants under the platform's JWKS, read at most every
// jwksMaxAge, and read again when a grant fails under a cached set (the
// platform may have rotated). Reads are spaced jwksMinReread apart whatever
// asks for them, so neither a stream of bad tokens nor an outage costs the
// platform more than one read per interval. A forced read that must wait,
// waits, so a grant under a key rotated moments ago verifies instead of being
// dropped; it waits without the lock, so grants the cached set verifies are
// not held behind it, and concurrent askers share the one read in flight.
// Keys past jwksMaxAge are never used: a JWKS that cannot be read verifies
// nothing.
type keyCache struct {
	fetch func(ctx context.Context) (workspacelink.KeySet, error)
	now   func() time.Time                                // test clock; default time.Now
	pause func(ctx context.Context, d time.Duration) bool // test wait; default sleep

	mu       sync.Mutex
	keys     workspacelink.KeySet
	at       time.Time // the last successful read
	tried    time.Time // the start of the last read, successful or not
	lastErr  error
	inflight chan struct{} // closed when the read in flight ends; nil when none is
}

func (k *keyCache) clock() time.Time {
	if k.now != nil {
		return k.now()
	}
	return time.Now()
}

func (k *keyCache) wait(ctx context.Context, d time.Duration) bool {
	if k.pause != nil {
		return k.pause(ctx, d)
	}
	return sleep(ctx, d)
}

var errNoKeys = errors.New("workspacenode: no current grant keys")

// current is the cached set while it is younger than jwksMaxAge. Callers hold mu.
func (k *keyCache) current() (workspacelink.KeySet, bool) {
	if k.keys != nil && k.clock().Sub(k.at) < jwksMaxAge {
		return k.keys, true
	}
	return nil, false
}

// failure is the last read's error, or errNoKeys. Callers hold mu.
func (k *keyCache) failure() error {
	if k.lastErr != nil {
		return k.lastErr
	}
	return errNoKeys
}

// set returns the keys and whether they came from the cache without a read.
// force asks for a read even though the cached set is current.
func (k *keyCache) set(ctx context.Context, force bool) (workspacelink.KeySet, bool, error) {
	k.mu.Lock()
	if keys, ok := k.current(); ok && !force {
		k.mu.Unlock()
		return keys, true, nil
	}
	if ch := k.inflight; ch != nil {
		k.mu.Unlock()
		return k.join(ctx, ch)
	}
	gap := jwksMinReread - k.clock().Sub(k.tried)
	if k.tried.IsZero() {
		gap = 0
	} else if gap > 0 && !force {
		// The cached set is past its age and the last read was just now and
		// failed: an outage. Answer that failure and read nothing.
		defer k.mu.Unlock()
		return nil, false, k.failure()
	}
	ch := make(chan struct{})
	k.inflight = ch
	k.mu.Unlock()
	keys, fetched, err := k.read(ctx, gap)
	k.mu.Lock()
	defer k.mu.Unlock()
	if !fetched {
		// Cancelled while waiting out the interval: nothing was read, so
		// nothing is known about the set, which stays as it was.
		k.inflight = nil
		close(ch)
		return nil, false, err
	}
	if err != nil {
		// A read that failed leaves no set behind: the platform may have
		// withdrawn a key in it, and the node now knows it cannot tell.
		k.keys, k.lastErr = nil, fmt.Errorf("workspacenode: reading the grant keys: %w", err)
	} else {
		k.keys, k.at, k.lastErr = keys, k.clock(), nil
	}
	k.inflight = nil
	close(ch)
	return keys, false, k.lastErr
}

// join waits for the read in flight and answers what it found.
func (k *keyCache) join(ctx context.Context, ch <-chan struct{}) (workspacelink.KeySet, bool, error) {
	select {
	case <-ch:
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if keys, ok := k.current(); ok && k.lastErr == nil {
		return keys, false, nil
	}
	return nil, false, k.failure()
}

// read waits out gap, without the lock, then fetches. Only the holder of
// inflight calls it.
func (k *keyCache) read(ctx context.Context, gap time.Duration) (keys workspacelink.KeySet, fetched bool, err error) {
	if gap > 0 && !k.wait(ctx, gap) {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		return nil, false, context.Canceled
	}
	k.mu.Lock()
	k.tried = k.clock()
	k.mu.Unlock()
	keys, err = k.fetch(ctx)
	return keys, true, err
}

func (k *keyCache) Verify(ctx context.Context, token string) (workspacelink.Grant, error) {
	keys, cached, err := k.set(ctx, false)
	if err != nil {
		return workspacelink.Grant{}, err
	}
	g, err := workspacelink.JWSVerifier{Keys: keys}.Verify(ctx, token)
	if err == nil || !cached {
		return g, err
	}
	if keys, _, err = k.set(ctx, true); err != nil {
		return workspacelink.Grant{}, err
	}
	return workspacelink.JWSVerifier{Keys: keys}.Verify(ctx, token)
}

func next(d time.Duration) time.Duration { return min(2*d, maxBackoff) }

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// sharedCheckout makes the node's checkout readable and never writable by
// anyone but cilockd (core.sharedRepository=0644), so the agent's box can
// clone it: a new one by git init, one an older node made by setting the
// config, after which new objects are readable; objects it already holds keep
// their modes (c6h.md).
func sharedCheckout(ctx context.Context, repo string) error {
	// The checkout root takes the agent's group from its setgid parent
	// (nodeunit.ComputeDir, 2751 cilockd:<agent gid>) and is 0750: the agent
	// gets in through the group, no other account at all (the fill's user
	// can search the parent, never this). Inside, git keeps what it writes
	// readable by others (core.sharedRepository=0644), which only accounts
	// past this root reach: cilockd is not in the agent's group, so a group
	// scheme inside would lose setgid on its chmods.
	if err := os.MkdirAll(repo, 0o750); err != nil {
		return err
	}
	if err := os.Chmod(repo, 0o750); err != nil { // #nosec G302 -- the agent's group (from the setgid parent) reads; others, the fill's user included, do not
		return err
	}
	argv := []string{"-C", repo, "config", "core.sharedRepository", "0644"}
	switch _, err := os.Stat(filepath.Join(repo, ".git")); {
	case errors.Is(err, os.ErrNotExist):
		argv = []string{"init", "-q", "--shared=0644", repo}
	case err != nil:
		return err
	}
	if out, err := exec.CommandContext(ctx, "git", argv...).CombinedOutput(); err != nil { //nolint:gosec // fixed program and arguments
		return fmt.Errorf("workspacenode: git %s: %w: %s", argv[0], err, out)
	}
	return nil
}
