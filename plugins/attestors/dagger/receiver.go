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

package dagger

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// maxBody bounds one export request after decompression. Dagger's exporter
// batches a few hundred kilobytes per request.
const maxBody = 64 << 20

// maxRejected bounds the rejection reasons kept for the predicate.
const maxRejected = 16

// receiver is a minimal OTLP/HTTP endpoint on the loopback interface. It
// accepts protobuf trace exports and keeps their spans in memory; it accepts
// and discards log and metric exports so the exporter does not retry them. It
// makes no outbound connection.
type receiver struct {
	set      *spanSet
	srv      *http.Server
	ln       net.Listener
	endpoint string
	done     chan struct{}

	inflight sync.WaitGroup
	// decodeMu lets one trace export be read and decoded at a time, so
	// concurrent senders cannot each hold a 64 MiB body in memory at once.
	decodeMu sync.Mutex

	mu       sync.Mutex
	requests int
	rejected []string
}

// stopTimeout bounds how long stop waits for exports in flight; a var so a
// test can cut it short.
var stopTimeout = 10 * time.Second

// listenLoopback is a variable so a test can make the listen fail.
var listenLoopback = func() (net.Listener, error) { return net.Listen("tcp", "127.0.0.1:0") }

func startReceiver() (*receiver, error) {
	ln, err := listenLoopback()
	if err != nil {
		return nil, err
	}
	r := &receiver{set: newSpanSet(), ln: ln, endpoint: "http://" + ln.Addr().String(), done: make(chan struct{})}
	r.srv = &http.Server{Handler: r, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		defer close(r.done)
		_ = r.srv.Serve(ln)
	}()
	return r, nil
}

// stop closes the listener and waits for every in-flight export handler to
// return, so the record is taken after the last span or rejection is in. An
// export cut off by the shutdown timeout is recorded as a rejection.
func (r *receiver) stop() {
	ctx, cancel := context.WithTimeout(context.Background(), stopTimeout)
	defer cancel()
	if err := r.srv.Shutdown(ctx); err != nil {
		_ = r.srv.Close()
		r.addRejection("receiver shut down with an export still in flight: " + err.Error())
	}
	<-r.done
	r.inflight.Wait()
}

// maxReason bounds one rejection reason; a reason can quote a sender's header.
const maxReason = 256

func (r *receiver) addRejection(reason string) {
	if len(reason) > maxReason {
		reason = reason[:maxReason] + "..."
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.rejected) < maxRejected {
		r.rejected = append(r.rejected, reason)
	}
}

func (r *receiver) reject(w http.ResponseWriter, code int, reason string) {
	r.addRejection(reason)
	http.Error(w, reason, code)
}

func (r *receiver) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	r.inflight.Add(1)
	defer r.inflight.Done()
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch req.URL.Path {
	case "/v1/traces":
	case "/v1/logs", "/v1/metrics":
		_, _ = io.Copy(io.Discard, io.LimitReader(req.Body, maxBody))
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
		return
	default:
		http.NotFound(w, req)
		return
	}
	if ct := req.Header.Get("Content-Type"); !strings.Contains(ct, "protobuf") {
		r.reject(w, http.StatusUnsupportedMediaType, fmt.Sprintf("trace export with content type %q: only http/protobuf is read", ct))
		return
	}
	r.decodeMu.Lock()
	defer r.decodeMu.Unlock()
	body, err := readBody(req)
	if err != nil {
		r.reject(w, http.StatusRequestEntityTooLarge, "trace export unreadable: "+err.Error())
		return
	}
	if err := decodeExportRequest(body, r.set); err != nil {
		r.reject(w, http.StatusBadRequest, "trace export did not decode: "+err.Error())
		return
	}
	r.mu.Lock()
	r.requests++
	r.mu.Unlock()
	// An empty ExportTraceServiceResponse is zero bytes: full success.
	w.Header().Set("Content-Type", "application/x-protobuf")
	w.WriteHeader(http.StatusOK)
}

var errTooLarge = errors.New("larger than 64 MiB")

func readBody(req *http.Request) ([]byte, error) {
	var src io.Reader = req.Body
	switch req.Header.Get("Content-Encoding") {
	case "", "identity":
	case "gzip":
		zr, err := gzip.NewReader(req.Body)
		if err != nil {
			return nil, err
		}
		defer func() { _ = zr.Close() }()
		src = zr
	default:
		return nil, fmt.Errorf("content encoding %q", req.Header.Get("Content-Encoding"))
	}
	b, err := io.ReadAll(io.LimitReader(src, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBody {
		return nil, errTooLarge
	}
	return b, nil
}
