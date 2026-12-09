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

//go:build windows

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
)

// serveOwnerPipe is what `cilock daemon _serve` does on Windows when TCP was
// not asked for: serve MCP on the owner-only named pipe, as the service the
// SCM started or, from a console, as the same account (which the pipe refuses
// unless it is the cilockd service account). It reports handled=false when
// a console operator explicitly chose a loopback address, which the caller
// serves as it always did; under the SCM the address is ignored. There is no
// fallback from a failed pipe to TCP
// (docs/design/planned/cilockd-windows-service.md).
func serveOwnerPipe(ctx context.Context, listen string, log io.Writer) (handled bool, err error) {
	if cilockd.IsWindowsService() {
		// The service control manager started this process: it is the owner
		// pipe, always, and it must answer the SCM. A listen address in the
		// machine's environment is for a console run, so it cannot send the
		// installed service down the TCP path, where nothing calls svc.Run and
		// the SCM would call the start a failure on every boot.
		if listen != "" {
			_, _ = fmt.Fprintf(log, "cilockd: ignoring the listen address %q: the installed service serves the owner pipe only; run `cilock daemon _serve --listen` from a console for TCP\n", listen)
		}
		return true, cilockd.RunService(func(ctx context.Context, ready func() error) error {
			return runOwnerPipe(ctx, log, ready)
		})
	}
	if listen != "" {
		return false, nil
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt)
	defer stop()
	return true, runOwnerPipe(ctx, log, func() error { return nil })
}

func runOwnerPipe(ctx context.Context, log io.Writer, ready func() error) error {
	owner, err := cilockd.ReadInstallOwner()
	if err != nil {
		return fmt.Errorf("cilockd: %w (reinstall with cilock daemon install)", err)
	}
	stateDir, err := cilockd.PublicStateDir()
	if err != nil {
		return err
	}
	id := cilockd.NewOwnerPipeIdentity(stateDir, log)
	id.Check(ctx)
	ln, err := cilockd.ListenOwnerPipe(owner, id, log)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()
	cfg, err := daemonConfig(id, daemonInstalledPlatform(), Version)
	if err != nil {
		return err
	}
	// The status tool and `cilock daemon status` name what is served; without
	// this the default (loopback TCP) was reported for a daemon that opens no port.
	cfg.Listener = "pipe:" + cilockd.OwnerPipeName
	setServedListener(cfg.Listener)
	h, err := cilockd.Handler(cfg)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: h, ConnContext: cilockd.ConnContext, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	_, _ = fmt.Fprintf(log, "cilockd: serving MCP on %s for %s only; no TCP port is open\n", cilockd.OwnerPipeName, owner)
	if err := ready(); err != nil {
		return err
	}
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
