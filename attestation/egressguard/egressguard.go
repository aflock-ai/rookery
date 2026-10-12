// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package egressguard keeps a package's tests off the network (#12318).
//
// Three cilock ring tests signed against the hosted platform TSA, and a TLS
// handshake timeout at platform.testifysec.com failed an unrelated mint. A
// ring test must not depend on any host but this one.
//
// Run is called from a test binary's TestMain. It starts a forward proxy on
// loopback that refuses every request and records the host it was asked for,
// and points HTTP_PROXY and HTTPS_PROXY at it before any test runs. Every
// client built on http.DefaultTransport (every cilock client that sets no
// transport of its own) then tries the proxy first for a non-loopback host.
// Go never proxies a loopback or localhost target (http.ProxyFromEnvironment),
// so httptest servers are untouched. Child processes inherit the environment,
// so a test that shells out to curl or npm is caught the same way; NO_PROXY
// names loopback so those children still reach an httptest server directly.
// After the run, the binary fails and names every host a test tried to reach,
// even when the test that made the request passed.
//
// The one sanctioned exception is toolchain setup: a test that builds a binary
// with `go build` before it runs it may need the module cache filled, which is
// the toolchain's traffic, not the test's. Such a child takes SetupEnv(), the
// environment as it was before the guard, for that command alone. Nothing is
// exempted process-wide, so the test and every other child stay guarded
// whatever host the toolchain's fetches go to (a module proxy can redirect a
// download to another host, so a host list is not the boundary, #12445).
//
// It lives in the attestation module so every rookery module can install it.
// It is test infrastructure: nothing outside a TestMain may call it.
package egressguard

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
)

type guard struct {
	ln    net.Listener
	mu    sync.Mutex
	hosts map[string]struct{}
}

// proxyVars are the variables install overwrites.
var proxyVars = []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy"}

// before holds each proxy variable as it was when install ran, for SetupEnv.
// A nil entry means the variable was unset.
var (
	beforeMu sync.Mutex
	before   map[string]*string
)

// Run installs the guard, runs the tests and returns the exit code: the tests'
// own code, or 1 when they passed but something tried to leave the host.
func Run(m *testing.M) int {
	g, err := start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "egress guard:", err)
		return 1
	}
	g.install()
	code := m.Run()
	if msg := g.report(); msg != "" {
		fmt.Fprintln(os.Stderr, msg)
		if code == 0 {
			code = 1
		}
	}
	return code
}

func start() (*guard, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	g := &guard{ln: ln, hosts: map[string]struct{}{}}
	go g.serve()
	return g, nil
}

func (g *guard) serve() {
	for {
		conn, err := g.ln.Accept()
		if err != nil {
			return
		}
		go g.refuse(conn)
	}
}

// loopbackNoProxy is the NO_PROXY value the guard installs: loopback only.
const loopbackNoProxy = "localhost,127.0.0.1,::1"

const forbidden = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

// refuse reads one proxied request (a CONNECT for https, an absolute-URI
// request for http), records its target host and answers 403.
func (g *guard) refuse(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	req, err := http.ReadRequest(bufio.NewReader(conn))
	if err != nil {
		return
	}
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	if !isLoopbackHost(host) {
		// Named as it happens, so `go test -v` places it under the test
		// that made the request.
		fmt.Fprintf(os.Stderr, "egress guard: refused a request to %s\n", host)
		g.mu.Lock()
		g.hosts[host] = struct{}{}
		g.mu.Unlock()
	}
	_, _ = fmt.Fprint(conn, forbidden)
}

func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// install points the process's proxy environment at the guard. It must run
// before the first request, because http.ProxyFromEnvironment reads the
// environment once. Child processes inherit it. It first records the values it
// replaces, for SetupEnv.
func (g *guard) install() {
	saved := make(map[string]*string, len(proxyVars))
	for _, k := range proxyVars {
		if v, ok := os.LookupEnv(k); ok {
			saved[k] = &v
		} else {
			saved[k] = nil
		}
	}
	beforeMu.Lock()
	before = saved
	beforeMu.Unlock()

	proxy := "http://" + g.ln.Addr().String()
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		_ = os.Setenv(k, proxy)
	}
	// Only loopback is exempt. Go ignores this for loopback anyway; curl and
	// npm do not, and would otherwise send a request for an httptest server
	// to the guard.
	for _, k := range []string{"NO_PROXY", "no_proxy"} {
		_ = os.Setenv(k, loopbackNoProxy)
	}
}

// SetupEnv returns the current environment with every proxy variable put back
// as it was before the guard was installed: the environment for a toolchain
// setup command, such as the `go build` a test runs to produce the binary it
// then exercises. Give it to that command only (cmd.Env); everything the test
// itself does, and every other child, stays behind the guard. Without an
// installed guard it returns os.Environ() unchanged.
func SetupEnv() []string {
	beforeMu.Lock()
	saved := before
	beforeMu.Unlock()
	env := os.Environ()
	if saved == nil {
		return env
	}
	out := make([]string, 0, len(env))
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if _, managed := saved[k]; !managed {
			out = append(out, kv)
		}
	}
	for _, k := range proxyVars {
		if v := saved[k]; v != nil {
			out = append(out, k+"="+*v)
		}
	}
	return out
}

func (g *guard) report() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.hosts) == 0 {
		return ""
	}
	hosts := make([]string, 0, len(g.hosts))
	for h := range g.hosts {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	return "tests tried to reach hosts other than loopback (#12318): " + strings.Join(hosts, ", ") +
		". A ring test must not depend on the network: serve the endpoint from httptest, or pass --offline."
}
