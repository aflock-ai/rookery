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

//go:build unix

package nodestatus

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"syscall"
	"time"
)

// Socket reads the socket at p: its type, owner and mode from lstat, then
// whether anything answers a connect. It writes nothing on the connection.
func (r Reader) Socket(id, p string) Fact {
	ev := []Item{{"path", p}}
	lstat := r.Lstat
	if lstat == nil {
		lstat = os.Lstat
	}
	fi, err := lstat(r.path(p))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return describe(id, StateAbsent, ev)
	case err != nil:
		return unknown(id, err, ev...)
	}
	if fi.Mode().Type() != fs.ModeSocket {
		return describe(id, StateUnsafe, append(ev, Item{keyType, fi.Mode().Type().String() + " (not a socket)"}))
	}
	_, own := owner(fi)
	ev = append(ev, own...)
	ev = append(ev, Item{"mode", fmt.Sprintf("%04o", fi.Mode().Perm())})
	dial := r.Dial
	if dial == nil {
		dial = dialUnix
	}
	switch err := dial(r.path(p)); {
	case err == nil:
		return describe(id, StateListening, ev)
	case errors.Is(err, syscall.ECONNREFUSED):
		return describe(id, StateStale, ev)
	default:
		return unknown(id, fmt.Errorf("connect: %w", err), ev...)
	}
}

func dialUnix(p string) error {
	c, err := net.DialTimeout("unix", p, 2*time.Second)
	if err != nil {
		return err
	}
	return c.Close()
}
