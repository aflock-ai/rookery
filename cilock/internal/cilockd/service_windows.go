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

package cilockd

import (
	"context"
	"errors"
	"time"

	"golang.org/x/sys/windows/svc"
)

// IsWindowsService reports whether the service control manager started this
// process.
func IsWindowsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// serviceStopWait bounds how long a stop request waits for serve to return
// before the service reports stopped anyway.
const serviceStopWait = 10 * time.Second

// serviceBindFailed is the service-specific exit code of a start that never
// reached Running, so the SCM counts it as a failure and applies the recovery
// actions.
const serviceBindFailed = 1

// RunService runs serve under the service control manager (windows.md W03).
// It reports Running only when serve calls ready, which it does after the
// listener is bound, and stops serve by cancelling its context on Stop or
// Shutdown. A serve that returns before ready ends the service with a
// non-zero service-specific exit code.
func RunService(serve func(ctx context.Context, ready func() error) error) error {
	return svc.Run(DaemonServiceName, &serviceHandler{serve: serve})
}

type serviceHandler struct {
	serve func(ctx context.Context, ready func() error) error
}

func (h *serviceHandler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	running := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- h.serve(ctx, func() error {
			close(running)
			status <- svc.Status{State: svc.Running, Accepts: accepted}
			return nil
		})
	}()
	for {
		select {
		case err := <-done:
			select {
			case <-running:
				// Served and ended: a clean end is a stop; an error is a failure.
				if err != nil && !errors.Is(err, context.Canceled) {
					return true, serviceBindFailed
				}
				return false, 0
			default:
				return true, serviceBindFailed
			}
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(serviceStopWait):
				}
				return false, 0
			}
		}
	}
}
