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

package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime/metrics"
	"strconv"
	"sync"
	"time"
)

// workerNonce is the request nonce, kept so tests can forge frames the way a
// compromised worker could.
var workerNonce []byte

// WorkerMain is the child's entry point. The cilock hidden subcommand and the
// judge-api worker mode call it with the evaluation, and it never returns.
// Request arrives on stdin, the verdict leaves on fd 3. A policy's own stdout
// or stderr output cannot corrupt the verdict. Exit status: 0 only after the
// verdict was fully written; anything else is a refusal at the parent.
//
// fd 3 is wrapped exactly once, here. A second os.NewFile(3, ...) anywhere in
// the worker makes two Files over one descriptor, and whichever is garbage
// collected first closes the real verdict pipe under the other (EBADF at
// write time: found by a test that did this). Duplicate the descriptor first
// if a second handle is ever needed (TestSecondWrapperOfFD3NeedsADup).
func WorkerMain(fn Func) {
	os.Exit(runWorker(os.Stdin, os.NewFile(verdictFD, "verdict"), fn))
}

func runWorker(stdin io.Reader, out io.Writer, fn Func) int {
	payload, _, err := readFrame(stdin, maxRequest, false)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sandbox worker:", err)
		return 3
	}
	var rf requestFrame
	if err := json.Unmarshal(payload, &rf); err != nil || len(rf.Nonce) != nonceLen {
		fmt.Fprintln(os.Stderr, "sandbox worker: bad request")
		return 3
	}
	workerNonce = rf.Nonce
	guardMemory(out, rf.Nonce)
	// The parent keeps our stdin open until it is done with us. EOF means the
	// parent is gone (or gave up): stop rather than outlive it.
	go func() {
		_, _ = io.Copy(io.Discard, stdin)
		os.Exit(137)
	}()

	var v verdictFrame
	res, err := fn(context.Background(), rf.Request)
	switch err {
	case nil:
		v = verdictFrame{Status: statusOK, Result: &res}
		if v.Result.Deny == nil {
			v.Result.Deny = []string{}
		}
		if v.Result.Missing == nil {
			v.Result.Missing = []string{}
		}
	default:
		if r, ok := IsRefusal(err); ok {
			v = verdictFrame{Status: statusRefuse, Code: r.Code, Msg: r.Detail}
		} else {
			v = verdictFrame{Status: statusErr, Msg: err.Error()}
		}
	}
	return emit(out, rf.Nonce, v)
}

var (
	emitMu   sync.Mutex
	emitDone bool
)

// emit writes the one verdict this worker will ever write. The memory guard
// and the normal path race for it; the loser writes nothing.
func emit(out io.Writer, nonce []byte, v verdictFrame) int {
	emitMu.Lock()
	defer emitMu.Unlock()
	if emitDone {
		return 0
	}
	emitDone = true
	b, err := json.Marshal(v)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sandbox worker: encode verdict:", err)
		return 4
	}
	if err := writeFrame(out, b, sum(nonce, b)); err != nil {
		fmt.Fprintln(os.Stderr, "sandbox worker: write verdict:", err)
		return 4
	}
	return 0
}

// guardMemory is defense in depth for hosts where the parent can only poll:
// from inside the child, every guardPoll, compare the Go runtime's resident
// estimate with the cap the parent put in SBX_CAP, and on 90% report a
// memory refusal and exit. It reads in-process counters (no /proc scan), so
// it reacts about two orders of magnitude faster than the parent's poll. It
// sees only Go-runtime memory, not cgo or mmap, and a single allocation step
// larger than the headroom still passes it; the parent's poll and the cgroup
// remain the authority.
func guardMemory(out io.Writer, nonce []byte) {
	limit, err := strconv.ParseUint(os.Getenv(capEnv), 10, 64)
	if err != nil || limit == 0 || os.Getenv(noGuardEnv) != "" {
		return
	}
	limit = limit / 10 * 9
	go func() {
		s := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
		for range time.Tick(guardPoll) {
			metrics.Read(s)
			if s[0].Value.Kind() != metrics.KindUint64 || s[1].Value.Kind() != metrics.KindUint64 {
				continue
			}
			if s[0].Value.Uint64()-s[1].Value.Uint64() > limit {
				emit(out, nonce, verdictFrame{Status: statusRefuse, Code: CodeMemory, Msg: "worker memory guard"})
				os.Exit(0)
			}
		}
	}()
}

const (
	capEnv     = "SBX_CAP"
	noGuardEnv = "SBX_NOGUARD"
	guardPoll  = time.Millisecond
)
