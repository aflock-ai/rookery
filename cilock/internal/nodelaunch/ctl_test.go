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

//go:build linux

// jade:ring local

package nodelaunch

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
	"github.com/aflock-ai/rookery/cilock/internal/testhome"
	"github.com/stretchr/testify/require"
)

func pubB64(t *testing.T, curve elliptic.Curve) string {
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(der)
}

func goodHello(t *testing.T) nodectl.Hello {
	d := strings.Repeat("ab", 32)
	return nodectl.Hello{Type: nodectl.TypeHello, AgentExeSHA256: d, CilockExeSHA256: d, EnvNamesSHA256: d, SessionPubDERB64: pubB64(t, elliptic.P256())}
}

// shim plays the in-box side: connect, read spec, send hello, read verdict.
func shim(t *testing.T, sock string, hello nodectl.Hello) (chan nodectl.Spec, chan nodectl.Verdict) {
	specs, verdicts := make(chan nodectl.Spec, 1), make(chan nodectl.Verdict, 1)
	go func() {
		defer close(verdicts)
		var c net.Conn
		var err error
		for i := 0; i < 200; i++ {
			if c, err = net.Dial("unix", sock); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err != nil {
			return
		}
		defer c.Close()
		r := nodectl.NewReader(c)
		var s nodectl.Spec
		if nodectl.Read(r, &s) != nil {
			return
		}
		specs <- s
		var v nodectl.Verdict
		if nodectl.Write(c, hello) == nil && nodectl.Read(r, &v) == nil {
			verdicts <- v
		}
	}()
	return specs, verdicts
}

func ctlFixture(t *testing.T) (CtlHandshake, Launch, string, *[]*ecdsa.PublicKey) {
	sock := testhome.SocketPath(t, "ctl.sock")
	seen := &[]*ecdsa.PublicKey{}
	h := CtlHandshake{
		SocketPath: func(string) string { return sock },
		OnHello: func(_ context.Context, l Launch, _ nodectl.Hello, k *ecdsa.PublicKey) error {
			*seen = append(*seen, k)
			*l.receipt = issued{gitoid: "gitoid:sha256:fixture"} // as Receipts.OnHello does after the upload
			return nil
		},
		Timeout: 5 * time.Second,
	}
	l := Launch{ID: "launch-1", User: "agent1", UID: os.Getuid(), MainPID: uint32(os.Getpid()), Argv: []string{"/usr/bin/true"}, receipt: new(issued)} // #nosec G115 -- a pid fits
	return h, l, sock, seen
}

func TestCtlHandshakeSendsSpecAndGoesOnlyAfterOnHello(t *testing.T) {
	h, l, sock, seen := ctlFixture(t)
	specs, verdicts := shim(t, sock, goodHello(t))
	require.NoError(t, h.Run(context.Background(), l))
	require.Equal(t, nodectl.Spec{Type: nodectl.TypeSpec, LaunchID: "launch-1", Argv: []string{"/usr/bin/true"}}, <-specs)
	require.Equal(t, nodectl.Verdict{Type: nodectl.TypeGo}, <-verdicts)
	require.Len(t, *seen, 1)
	_, err := os.Stat(sock)
	require.ErrorIs(t, err, os.ErrNotExist, "the one-shot socket is gone after the launch")
}

func TestCtlHandshakeRefusesWhatItCannotBind(t *testing.T) {
	bad := goodHello(t)
	bad.AgentExeSHA256 = "nothex"
	p384 := goodHello(t)
	p384.SessionPubDERB64 = pubB64(t, elliptic.P384())
	garbage := goodHello(t)
	garbage.SessionPubDERB64 = "!!"
	for name, tc := range map[string]struct {
		hello   nodectl.Hello
		onHello error
		code    string
	}{
		"bad digest":     {bad, nil, "hello"},
		"p384 key":       {p384, nil, "session-key"},
		"not base64":     {garbage, nil, "session-key"},
		"readback fails": {goodHello(t), errors.New("cap_bnd failed"), "boundary"},
	} {
		h, l, sock, _ := ctlFixture(t)
		if tc.onHello != nil {
			h.OnHello = func(context.Context, Launch, nodectl.Hello, *ecdsa.PublicKey) error { return tc.onHello }
		}
		_, verdicts := shim(t, sock, tc.hello)
		require.Error(t, h.Run(context.Background(), l), name)
		require.Equal(t, nodectl.Verdict{Type: nodectl.TypeRefuse, Code: tc.code}, <-verdicts, name)
	}
}

// Only the unit's main process, as the agent uid, gets a spec at all.
func TestCtlHandshakeTalksOnlyToTheUnitsMainProcess(t *testing.T) {
	for name, mutate := range map[string]func(*Launch){
		"other pid": func(l *Launch) { l.MainPID++ },
		"other uid": func(l *Launch) { l.UID++ },
	} {
		h, l, sock, seen := ctlFixture(t)
		mutate(&l)
		specs, verdicts := shim(t, sock, goodHello(t))
		require.ErrorContains(t, h.Run(context.Background(), l), "not the unit's main pid", name)
		_, ok := <-verdicts
		require.False(t, ok, name)
		require.Empty(t, specs, name)
		require.Empty(t, *seen, name)
	}
}

func TestCtlHandshakeGivesUpWhenNoShimConnects(t *testing.T) {
	h, l, _, _ := ctlFixture(t)
	h.Timeout = 50 * time.Millisecond
	require.ErrorContains(t, h.Run(context.Background(), l), "did not connect")
}

// Go is the shim's licence to exec the agent, so the node checks that the
// platform holds the receipt before it writes go, not after. An OnHello that
// returns nil without uploading one, a launch with nowhere to record it, and no
// OnHello at all each get a refusal over the real socket, and never a go.
func TestCtlHandshakeNeverSendsGoWithoutAnUploadedReceipt(t *testing.T) {
	noop := func(context.Context, Launch, nodectl.Hello, *ecdsa.PublicKey) error { return nil }
	for _, tc := range []struct {
		name    string
		onHello func(context.Context, Launch, nodectl.Hello, *ecdsa.PublicKey) error
		receipt *issued
	}{
		{"onhello_issues_nothing", noop, new(issued)},
		{"no_receipt_slot", noop, nil},
		{"no_onhello", nil, new(issued)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, l, sock, _ := ctlFixture(t)
			h.OnHello, l.receipt = tc.onHello, tc.receipt
			_, verdicts := shim(t, sock, goodHello(t))
			err := h.Run(context.Background(), l)
			require.ErrorIs(t, err, ErrReceipt)
			v, ok := <-verdicts
			require.True(t, ok, "the shim is told, not left hanging")
			require.Equal(t, nodectl.Verdict{Type: nodectl.TypeRefuse, Code: CodeReceipt}, v)
		})
	}
}
