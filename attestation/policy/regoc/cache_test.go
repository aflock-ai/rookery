// jade:ring local

package regoc

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
)

func TestCacheBoundedAndSingleCompile(t *testing.T) {
	c := NewCache(3)
	var builds atomic.Int32
	build := func(context.Context) (*Program, error) { builds.Add(1); return &Program{}, nil }
	caps := CapabilitiesDigest()
	key := func(b byte) Key { var k Key; k.PolicyDigest[0] = b; k.Caps = caps; return k }
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = c.Get(context.Background(), key(1), build) }()
	}
	wg.Wait()
	if builds.Load() != 1 {
		t.Fatalf("concurrent callers compiled %d times, want 1", builds.Load())
	}
	for b := byte(2); b < 20; b++ {
		_, _ = c.Get(context.Background(), key(b), build)
	}
	if c.Len() != 3 {
		t.Fatalf("cache holds %d entries, want the bound 3", c.Len())
	}
	// a different capabilities digest is a different entry
	k := key(19)
	k.Caps[0] ^= 1
	before := builds.Load()
	_, _ = c.Get(context.Background(), k, build)
	if builds.Load() != before+1 {
		t.Fatal("a key with other capabilities must not hit")
	}
}

func TestProgramConcurrentEval(t *testing.T) {
	mods := []Module{{Name: "push.rego", Source: readTestdata(t, "push.rego")}}
	eps := []Entrypoint{{Package: pushPkg, Rule: "deny"}}
	p := mustCompile(t, mods, eps)
	in := decode(t, `{"attestation":{"registrydigests":[{"reference":"registry.example.com/team/app:v1","digest":{"sha256":"abc123abc123ffff"}}]},"steps":{"build":{"https://aflock.ai/attestations/command-run/v0.2":{"stdout":"Successfully built abc123abc123"}}}}`)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if _, err := p.Eval(context.Background(), MapInput(in), Options{Strict: true}); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
