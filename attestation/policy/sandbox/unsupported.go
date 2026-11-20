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

//go:build !linux && !darwin

package sandbox

import (
	"context"
	"errors"
	"time"
)

// ErrUnsupported is returned on platforms without sandbox support (Windows is
// out of scope). The caller falls back to the in-process memory guard and logs
// that the hard cap is not in force.
var ErrUnsupported = errors.New("sandbox: unsupported platform; falling back to the in-process guard")

type Config struct {
	Exe          string
	Args, Env    []string
	Cap          uint64
	Timeout      time.Duration
	Poll         time.Duration
	ForcePolling bool
	Logf         func(string, ...any)
}
type Stats struct{}
type Sandbox struct{}

func Supported() bool                                         { return false }
func New(Config) (*Sandbox, error)                            { return nil, ErrUnsupported }
func (*Sandbox) Run(context.Context, Request) (Result, error) { return Result{}, ErrUnsupported }
func WorkerMain(Func)                                         { panic(ErrUnsupported) }
func ReadInput(Request) ([]byte, error)                       { return nil, ErrUnsupported }
