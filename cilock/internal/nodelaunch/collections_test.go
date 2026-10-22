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
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodesigner"
	"github.com/stretchr/testify/require"
)

// launchBackend signs as one launch, naming each envelope <launch>-<n>. A
// request arriving once hold is set blocks in the backend until release closes.
type launchBackend struct {
	id        string
	n         atomic.Int32
	hold      atomic.Bool
	entered   chan struct{}
	cancelled chan struct{} // closed once the held request's context ends
	release   chan struct{}
}

func (b *launchBackend) Sign(ctx context.Context, l nodesigner.Launch, _ string, _ []byte) ([]byte, string, *nodeevidence.Refusal) {
	if l.ID != b.id {
		return nil, "", &nodeevidence.Refusal{Code: nodeevidence.RefuseSignerBinding, Message: "wrong launch"}
	}
	if b.hold.Load() {
		close(b.entered)
		<-ctx.Done()
		close(b.cancelled)
		<-b.release // the upload completes regardless: it was already on its way
	}
	return []byte("{}"), fmt.Sprintf("%s-%d", b.id, b.n.Add(1)), nil
}

// signLine is a sign.request for a collection bound to receipt.
func signLine(launchID, receipt string) string {
	stmt, _ := json.Marshal(map[string]any{
		"_type": intoto.StatementTypeV1,
		"subject": []any{
			map[string]any{"name": "product", "digest": map[string]any{"sha256": strings.Repeat("ab", 32)}},
			map[string]any{"name": nodeevidence.SubjectLaunchReceipt, "digest": map[string]any{nodeevidence.LaunchReceiptDigest: receipt}},
		},
		"predicateType": nodesigner.PredicateTypes[0],
		"predicate":     map[string]any{"name": "step"},
	})
	b, _ := json.Marshal(nodeevidence.SignRequest{Type: nodeevidence.MsgSignRequest, LaunchID: launchID, ReceiptGitoid: receipt,
		PayloadType: intoto.PayloadType, PayloadB64: base64.StdEncoding.EncodeToString(stmt)})
	return string(b)
}

// signAt sends one request and returns the signed gitoid; safe off the test goroutine.
func signAt(path, line string) (string, error) {
	c, err := net.Dial("unix", path)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(eventWait))
	if _, err := c.Write([]byte(line + "\n")); err != nil {
		return "", err
	}
	b, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return "", err
	}
	var res nodeevidence.SignResult
	if err := json.Unmarshal(b, &res); err != nil {
		return "", err
	}
	if res.Refusal != nil {
		return "", errors.New(res.Refusal.Code)
	}
	return res.Gitoid, nil
}

type signedLaunch struct {
	e    *live
	b    *launchBackend
	path string
	line string
}

func startSignedLaunch(t *testing.T, id, user string) *signedLaunch {
	t.Helper()
	receipt := strings.Repeat(id[len(id)-1:], 64)
	b := &launchBackend{id: id, entered: make(chan struct{}), cancelled: make(chan struct{}), release: make(chan struct{})}
	l := doorLaunch()
	l.ID, l.User = id, user
	dr, path := openDoor(t, &SignerDoor{Proc: fixedProc(doorCgroup)}, stateUnits{st: UnitState{ActiveState: "active", InvocationID: invocation1}}, l)
	dr.serve(&nodesigner.Server{Launch: nodesigner.Launch{ID: id, ReceiptGitoid: receipt}, Backend: b, MaxStatementBytes: 1 << 16})
	l.door = dr
	end := &nodeevidence.LaunchEnded{Type: nodeevidence.MsgLaunchEnded, LaunchID: id, Collections: []string{}}
	return &signedLaunch{e: &live{Launch: l, done: make(chan struct{}), end: end}, b: b, path: path, line: signLine(id, receipt)}
}

// Two launches signing at once each end listing exactly the gitoids signed
// for them, including one still uploading when the end arrives; a launch
// that signed nothing lists [].
func TestLaunchEndedListsOnlyWhatThatLaunchSigned(t *testing.T) {
	s := &Server{}
	a := startSignedLaunch(t, "launch-a", "agent-a")
	b := startSignedLaunch(t, "launch-b", "agent-b")
	idle := startSignedLaunch(t, "launch-c", "agent-c")

	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for _, sl := range []*signedLaunch{a, a, b, b, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := signAt(sl.path, sl.line)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	_, err := signAt(a.path, b.line)
	require.Error(t, err, "a launch's door never signs for another launch")

	a.b.hold.Store(true)
	inFlight := make(chan string, 1)
	go func() {
		g, err := signAt(a.path, a.line)
		if err != nil {
			g = err.Error()
		}
		inFlight <- g
	}()
	<-a.b.entered
	go s.drop(a.e)
	<-a.b.cancelled // drop is closing the door
	// A correct node never closes done here, so this bound only decides how
	// long a broken one has to show it; it cannot fail a correct one.
	select {
	case <-a.e.done:
		t.Fatal("launch.ended was final while a signature was still uploading")
	case <-time.After(200 * time.Millisecond):
	}
	close(a.b.release)
	require.Equal(t, "launch-a-3", <-inFlight)
	<-a.e.done
	s.drop(b.e)
	s.drop(idle.e)

	require.ElementsMatch(t, []string{"launch-a-1", "launch-a-2", "launch-a-3"}, a.e.end.Collections)
	require.ElementsMatch(t, []string{"launch-b-1", "launch-b-2", "launch-b-3"}, b.e.end.Collections)
	require.NotNil(t, idle.e.end.Collections)
	require.Empty(t, idle.e.end.Collections)
	line, err := json.Marshal(idle.e.end)
	require.NoError(t, err)
	require.Contains(t, string(line), `"collections":[]`)
}
