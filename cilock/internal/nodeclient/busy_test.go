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

//go:build linux || darwin

// jade:ring local

package nodeclient

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

func refused(code string) nodeevidence.LaunchResult {
	return nodeevidence.LaunchResult{Type: nodeevidence.MsgLaunchResult, Refusal: &nodeevidence.Refusal{Code: code, Message: "m"}}
}

// node-busy is the one refusal a caller may retry unchanged; every judged
// refusal is not, and each keeps its code.
func TestOnlyNodeBusyIsRetryable(t *testing.T) {
	for code, retry := range map[string]bool{
		nodeevidence.RefuseNodeBusy: true,
		"busy":                      false,
		"unit":                      false,
		"request":                   false,
	} {
		n := newNode(t, refused(code))
		_, err := Launch(context.Background(), opts(n, ""), &bytes.Buffer{})
		var re *RefusalError
		require.True(t, errors.As(err, &re), code)
		require.Equal(t, code, re.Code)
		require.Equal(t, retry, re.Retryable(), code)
		require.Equal(t, retry, bytes.Contains([]byte(err.Error()), []byte("(retryable)")), code)
	}
}

// A node over its cap may answer and close before the request is written.
// The client's write then fails with a broken pipe, and the refusal already
// in the socket is still what it reports, never the pipe error.
func TestBusyAnswerBeforeTheRequestIsStillReported(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	require.NoError(t, err)
	conn := func(fd int) net.Conn {
		f := os.NewFile(uintptr(fd), "socketpair")
		defer func() { _ = f.Close() }() // FileConn holds its own dup
		c, err := net.FileConn(f)
		require.NoError(t, err)
		return c
	}
	node, cli := conn(fds[0]), conn(fds[1])
	defer func() { _ = cli.Close() }()
	require.NoError(t, json.NewEncoder(node).Encode(refused(nodeevidence.RefuseNodeBusy)))
	require.NoError(t, node.Close())
	n := &fakeNode{}
	o := opts(n, "")
	_, err = launch(cli, bufio.NewReaderSize(cli, maxLineBytes+1), o, nil)
	var re *RefusalError
	require.True(t, errors.As(err, &re), "got %v", err)
	require.True(t, re.Retryable())
}
