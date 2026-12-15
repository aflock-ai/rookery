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

//go:build !unix

package cirun

import (
	"errors"
	"os"
	"os/exec"
)

// setProcessGroup is a no-op: cilockd's CI runs on Linux and macOS only.
func setProcessGroup(*exec.Cmd) {}

// killGroup is a no-op: cilockd's CI runs on Linux and macOS only.
func killGroup(*exec.Cmd) {}

// openRegular opens nothing: cilockd's CI runs on Linux and macOS only.
func openRegular(string) (*os.File, error) { return nil, errors.New("not supported on this platform") }
