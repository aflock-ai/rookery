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

//go:build !linux && !windows

package cli

import (
	"context"
	"errors"
	"io"
)

// errNodeLinuxOnly is a variable so staticcheck cannot prove the caller's
// error check always true on the platforms that build this stub.
var errNodeLinuxOnly = errors.New("cilock node status: the node is a systemd unit and a TPM key, so it runs on Linux only")

type nodeStatusOptions struct {
	device, stateDir, platformURL, ekType string
	offline                               bool
}

func runNodeStatus(context.Context, io.Writer, nodeStatusOptions) error { return errNodeLinuxOnly }
