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

package workspacelink

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Grant is the claim set of the platform-signed token (pushgate-compute.md
// 4.6) that this package acts on. The node reads no tenant, issuer, audience
// or principal: a grant binds by workspace id, node key digest and agent key
// digest (C5b-D3), and the handshake proves the two keys.
type Grant struct {
	ID            string // unique per grant; a node accepts each ID once
	WorkspaceID   string // the workspace this grant is for
	NodeKeyDigest string // lowercase hex SHA-256 of the node's link key
	// AgentKeyDigest is the same digest of the key the agent proves at the
	// handshake. A link with an authenticated peer (ServePeer) accepts only a
	// grant that names that peer's key. Serve has no peer, so there it must be empty.
	AgentKeyDigest string
	Sha            string    // the commit the step runs at
	Step           string    // the step name the agent may run
	ExpiresAt      time.Time // short-lived (MaxGrantLifetime)
	// AgentEndpoint is the agent's reflected public IP:port, signed by the
	// platform. The node punches toward it and toward nothing else
	// (CheckPulled); the link itself does not read it.
	AgentEndpoint string
}

// Verifier checks the token's signature and returns its claims. The real one
// verifies the platform's ML-DSA-65 signature offline against the platform JWKS (jws.go);
// it need not check expiry or the identity claims, Node does (Node.checkGrant).
type Verifier interface {
	Verify(ctx context.Context, token string) (Grant, error)
}

var (
	stepRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	shaRE  = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	hexRE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	idRE   = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
)

// MaxGrantLifetime is the longest life the platform gives a grant
// (judge-api/pkg/computegrant MaxTTL). The node refuses a grant whose expiry
// lies further ahead than this plus maxGrantSkew, so a longer one is refused
// even when the platform signed it.
const (
	MaxGrantLifetime = 5 * time.Minute
	maxGrantSkew     = time.Minute // the platform's clock may run ahead of the node's
)

// ValidStep reports whether s is a legal step name.
func ValidStep(s string) bool { return stepRE.MatchString(s) }

// ErrGrant wraps every grant refusal.
var ErrGrant = errors.New("workspacelink: grant")

func grantErr(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrGrant, fmt.Sprintf(format, args...))
}

// checkGrant refuses a grant that is malformed, expired, or names another
// workspace or another node key. Every field the decision depends on is
// compared, and the zero value of any of them is a refusal.
func (n *Node) checkGrant(g Grant, peer string, now time.Time) error {
	switch {
	case !idRE.MatchString(g.ID):
		return grantErr("id is missing or malformed")
	case !shaRE.MatchString(g.Sha):
		return grantErr("sha %q is not a full lowercase hex object id", g.Sha)
	case !ValidStep(g.Step):
		return grantErr("step %q is not a legal step name", g.Step)
	case !hexRE.MatchString(g.NodeKeyDigest):
		return grantErr("node key digest is missing or malformed")
	case g.WorkspaceID == "":
		return grantErr("workspace id is missing")
	case g.ExpiresAt.IsZero():
		return grantErr("expiry is missing")
	}
	if g.WorkspaceID != n.WorkspaceID {
		return grantErr("grant is for workspace %q, this node is %q", g.WorkspaceID, n.WorkspaceID)
	}
	if g.AgentKeyDigest != "" && !hexRE.MatchString(g.AgentKeyDigest) {
		return grantErr("agent key digest is malformed")
	}
	if g.AgentKeyDigest != peer {
		return grantErr("grant names agent key %q, the peer's is %q", g.AgentKeyDigest, peer)
	}
	if g.NodeKeyDigest != n.NodeKeyDigest {
		return grantErr("grant names node key %s, this node's is %s", g.NodeKeyDigest, n.NodeKeyDigest)
	}
	if !now.Before(g.ExpiresAt) {
		return grantErr("grant expired at %s (now %s)", g.ExpiresAt.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	if g.ExpiresAt.Sub(now) > MaxGrantLifetime+maxGrantSkew {
		return grantErr("grant expires at %s, longer than %s from now (%s)", g.ExpiresAt.UTC().Format(time.RFC3339), MaxGrantLifetime+maxGrantSkew, now.UTC().Format(time.RFC3339))
	}
	return nil
}

// CheckPulled is the check a node runs on a grant its long-poll returned,
// before it sends a packet anywhere: the grant must pass checkGrant for the
// agent key it names (so it names one), and carry a public agent endpoint.
// It returns that endpoint, the only address the node may punch toward. It
// does not use the grant: Offer on the link still claims the ID once.
func (n *Node) CheckPulled(g Grant) (netip.AddrPort, error) {
	if !hexRE.MatchString(g.AgentKeyDigest) {
		return netip.AddrPort{}, grantErr("a pulled grant must name the agent's key")
	}
	if err := n.checkGrant(g, g.AgentKeyDigest, n.now()); err != nil {
		return netip.AddrPort{}, err
	}
	ep, err := PublicEndpoint(g.AgentEndpoint)
	if err != nil {
		return netip.AddrPort{}, grantErr("agent endpoint: %v", err)
	}
	return ep, nil
}

// usedGrants remembers accepted grant IDs until they expire, so a captured
// grant cannot start a second job. It is bounded by MaxGrantLifetime.
// With a log path it also appends each ID to that file, and syncs it, before
// the grant is acked, so a restart does not forget them; a grant that cannot be
// written down is not accepted. Each record is "\nID EXPIRY\n". The file is
// read once per process, and rewritten then and every compactEvery appends
// without the entries that have expired. What follows the last newline is a
// record a crash cut short; it was never acked and is ignored.
//
// Expiry here is judged by high, the latest time the node's clock has read,
// never by a clock that went back: an entry leaves only once high has passed
// its expiry, and a grant that high has passed is refused, so an ID that left
// can never be claimed again (formal/pushgate-compute,
// replay_after_clock_rollback). Every rewrite stores high as the record
// "\n@clock SECONDS\n" ('@' is no ID character) in the same rename that drops
// entries, so a restart keeps the mark that covers every entry the file no
// longer holds. That is what stops a replay; a restart may forget a later,
// unpersisted advance of the mark, which refuses only grants never used here,
// and those stay bounded by checkGrant's expiry and lifetime checks. A clock
// set forward and then corrected refuses grants until real time passes the
// mark: fail closed.
type usedGrants struct {
	mu      sync.Mutex
	loaded  bool
	appends int
	seen    map[string]time.Time
	high    time.Time
}

const (
	compactEvery = 256
	clockRecord  = "@clock"
)

// claim records id and reports false if it was already claimed. A grant
// expired by the high-water mark is a refusal (ErrGrant), not a duplicate.
func (u *usedGrants) claim(path, id string, expires, now time.Time) (bool, error) {
	// Wall time only: with a monotonic reading on both sides, After would
	// ignore a wall clock that went back and lower the mark.
	now, expires = now.Round(0), expires.Round(0)
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.seen == nil {
		u.seen = map[string]time.Time{}
	}
	if path != "" && !u.loaded {
		if err := u.load(path, now); err != nil {
			return false, err
		}
		u.loaded = true
	}
	if now.After(u.high) {
		u.high = now
	}
	for k, exp := range u.seen {
		if !u.high.Before(exp) {
			delete(u.seen, k)
		}
	}
	if !u.high.Before(expires) {
		return false, grantErr("grant %s expires at %s, which this node's clock already passed (it read %s; it reads %s now, so it went back) and a used grant may have been forgotten",
			id, expires.UTC().Format(time.RFC3339), u.high.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	if _, dup := u.seen[id]; dup {
		return false, nil
	}
	if path != "" {
		if err := u.persist(path, id, expires); err != nil {
			return false, err
		}
	}
	u.seen[id] = expires
	return true, nil
}

// persist writes the record down before the grant is acked, and compacts the
// file once enough have piled up.
func (u *usedGrants) persist(path, id string, expires time.Time) error {
	if err := appendLine(path, fmt.Sprintf("\n%s %d\n", id, expiresCeil(expires))); err != nil {
		return err
	}
	if u.appends++; u.appends < compactEvery {
		return nil
	}
	u.appends = 0
	u.seen[id] = expires // rewrite writes what is in seen, and this grant belongs there
	return u.rewrite(path)
}

func (u *usedGrants) load(path string, now time.Time) error {
	b, err := os.ReadFile(path) //nolint:gosec // the node's own state file
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	lines := strings.Split(string(b), "\n")
	lines = lines[:len(lines)-1] // the last element follows the final newline
	u.high = now
	for _, line := range lines {
		if ts, ok := strings.CutPrefix(line, clockRecord+" "); ok {
			if sec, perr := strconv.ParseInt(ts, 10, 64); perr == nil && time.Unix(sec, 0).After(u.high) {
				u.high = time.Unix(sec, 0)
			}
		}
	}
	for _, line := range lines {
		id, ts, ok := strings.Cut(line, " ")
		sec, perr := strconv.ParseInt(ts, 10, 64)
		if !ok || perr != nil || !idRE.MatchString(id) || !u.high.Before(time.Unix(sec, 0)) {
			continue
		}
		u.seen[id] = time.Unix(sec, 0)
	}
	if len(b) == 0 {
		return nil
	}
	return u.rewrite(path)
}

// rewrite replaces the file with the clock's high-water mark and the entries
// still held. The mark is rounded up, as an expiry is: a restart may refuse a
// grant in its last second, never take one back.
func (u *usedGrants) rewrite(path string) error {
	var keep strings.Builder
	fmt.Fprintf(&keep, "\n%s %d\n", clockRecord, expiresCeil(u.high))
	for id, exp := range u.seen {
		fmt.Fprintf(&keep, "\n%s %d\n", id, expiresCeil(exp))
	}
	tmp := path + ".tmp"
	if err := writeSynced(tmp, os.O_TRUNC, keep.String()); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func appendLine(path, s string) error {
	if err := writeSynced(path, os.O_APPEND, s); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path)) // the entry for a file this call may have just created
}

// writeSynced writes s to path and returns only once it is on disk.
func writeSynced(path string, mode int, s string) error {
	f, err := os.OpenFile(path, mode|os.O_CREATE|os.O_WRONLY, 0o600) //nolint:gosec // the node's own state file
	if err != nil {
		return err
	}
	_, err = f.WriteString(s)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // the directory of the node's own state file
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// expiresCeil is the expiry in whole seconds, rounded up: a used ID must not
// leave the log while its grant could still be presented.
func expiresCeil(t time.Time) int64 {
	if t.Nanosecond() > 0 {
		return t.Unix() + 1
	}
	return t.Unix()
}
