package regoc

import (
	"container/list"
	"context"
	"crypto/sha256"
	"fmt"
	"sort"
	"sync"

	"github.com/open-policy-agent/opa/v1/version"
)

// CapabilitiesDigest names the builtin set and OPA version a Program was
// compiled under. A cache key without it would hand a program compiled under
// other capabilities (or another OPA, whose planner may differ) to a verifier
// whose rego.go would refuse it.
func CapabilitiesDigest() [sha256.Size]byte {
	caps := RestrictedCapabilities()
	names := make([]string, 0, len(caps.Builtins))
	for _, b := range caps.Builtins {
		names = append(names, b.Name)
	}
	sort.Strings(names)
	h := sha256.New()
	h.Write([]byte(version.Version))
	h.Write([]byte{0})
	for _, n := range names {
		h.Write([]byte(n))
		h.Write([]byte{0})
	}
	var d [sha256.Size]byte
	copy(d[:], h.Sum(nil))
	return d
}

// Key identifies one compiled policy set.
type Key struct {
	PolicyDigest [sha256.Size]byte // digest of the signed modules
	Caps         [sha256.Size]byte // CapabilitiesDigest
	Probe        bool              // the strict-probe program of the same set
}

// Cache is a bounded LRU of compiled Programs, including negative results
// (a policy that failed to compile is not recompiled on every evaluation).
type Cache struct {
	mu  sync.Mutex
	max int
	ll  *list.List
	m   map[Key]*list.Element
}

type cacheItem struct {
	key  Key
	once sync.Once
	prog *Program
	err  error
}

// NewCache returns a cache holding at most max programs (min 1).
func NewCache(max int) *Cache {
	if max < 1 {
		max = 1
	}
	return &Cache{max: max, ll: list.New(), m: map[Key]*list.Element{}}
}

// Get returns the program for key, compiling it with build on a miss. Concurrent
// callers for one key wait for a single compile.
func (c *Cache) Get(ctx context.Context, key Key, build func(context.Context) (*Program, error)) (*Program, error) {
	c.mu.Lock()
	el, ok := c.m[key]
	if ok {
		c.ll.MoveToFront(el)
	} else {
		el = c.ll.PushFront(&cacheItem{key: key})
		c.m[key] = el
		for c.ll.Len() > c.max {
			old := c.ll.Back()
			c.ll.Remove(old)
			if oi, ok := old.Value.(*cacheItem); ok {
				delete(c.m, oi.key)
			}
		}
	}
	it, ok := el.Value.(*cacheItem)
	c.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("regoc: corrupt cache entry")
	}
	it.once.Do(func() { it.prog, it.err = build(context.WithoutCancel(ctx)) })
	return it.prog, it.err
}

// Len is the number of cached entries.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}
