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

package nodeegress

import (
	"errors"
	"net"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/nodectl"
)

// The control socket is how the node reads the proxy (design §4.2, §4.3):
// one JSON request line, one JSON reply line, then the proxy closes. Only a
// peer whose SO_PEERCRED uid is the node's is answered.
const (
	CtlStatus = "status"
	CtlReport = "report"
	ctlIOWait = 10 * time.Second
	// MaxReplyBytes bounds one reply line, for the node's reader: a report
	// at every cap (64 endpoints, 4,096 connections, 253-byte hosts) is
	// 1.93 MB (TestWorstCaseReportFitsTheReplyBound logs it).
	MaxReplyBytes = 4 << 20
)

// AllowlistPath and CtlSocketPath are fixed per instance; the instance name
// is validated by the caller (nodeunit.UnitName).
func AllowlistPath(instance string) string { return "/etc/cilock-node/egress/" + instance + ".allow" }
func CtlSocketPath(instance string) string { return "/run/cilock-egress/" + instance + "/ctl.sock" }

// CtlRequest asks for the proxy's status or its launch-egress/v1 report.
type CtlRequest struct {
	Type string `json:"type"`
}

// Status is what the proxy says it applied. The node cross-checks every field
// it can read itself (design §4.2); this is the proxy's self-report.
type Status struct {
	Type            string `json:"type"`
	PID             int    `json:"pid"`
	UID             int    `json:"uid"`
	ExeSHA256       string `json:"exe_sha256"`
	AllowlistSHA256 string `json:"allowlist_sha256"`
	ListenerInode   uint64 `json:"listener_inode"`
}

// ReportReply carries the report as of the moment the proxy read it.
type ReportReply struct {
	Type   string                    `json:"type"`
	Report nodeevidence.LaunchEgress `json:"report"`
}

// Ctl answers the node on its control socket.
type Ctl struct {
	Proxy  *Proxy
	Status Status
	// NodeUID is the only peer uid answered; PeerUID reads the peer's uid
	// from the kernel (SO_PEERCRED on Linux).
	NodeUID int
	PeerUID func(net.Conn) (int, error)

	wg sync.WaitGroup
}

// Serve answers on ln until it is closed, one connection at a time per
// goroutine, and waits for those in flight before returning.
func (c *Ctl) Serve(ln net.Listener) error {
	defer c.wg.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		c.wg.Add(1)
		go func() { defer c.wg.Done(); c.answer(conn) }()
	}
}

func (c *Ctl) answer(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	uid, err := c.PeerUID(conn)
	if err != nil || uid != c.NodeUID {
		return // a peer that is not the node gets nothing, not even an error
	}
	_ = conn.SetDeadline(time.Now().Add(ctlIOWait))
	var req CtlRequest
	if err := nodectl.Read(nodectl.NewReader(conn), &req); err != nil {
		return
	}
	reply, err := c.reply(req)
	if err != nil {
		_ = nodectl.Write(conn, nodectl.Verdict{Type: nodectl.TypeRefuse, Code: err.Error()})
		return
	}
	_ = nodectl.Write(conn, reply)
}

func (c *Ctl) reply(req CtlRequest) (any, error) {
	switch req.Type {
	case CtlStatus:
		s := c.Status
		s.Type = CtlStatus
		return s, nil
	case CtlReport:
		return ReportReply{Type: CtlReport, Report: c.Proxy.Report()}, nil
	}
	return nil, errors.New("unknown-request")
}
