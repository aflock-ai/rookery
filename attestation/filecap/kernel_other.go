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

//go:build !linux

package filecap

import "errors"

// Off Linux there are no file capabilities: secure is false, so nothing else
// is ever called.
type otherKernel struct{}

func osKernel() kernel { return otherKernel{} }

var errNotLinux = errors.New("file capabilities are Linux-only")

func (otherKernel) secure() (bool, error)          { return false, nil }
func (otherKernel) ids() (int, int, int, int)      { return 0, 0, 0, 0 }
func (otherKernel) tid() int                       { return 0 }
func (otherKernel) thread() (caps, error)          { return caps{}, errNotLinux }
func (otherKernel) setThread(_, _, _ uint64) error { return errNotLinux }
func (otherKernel) dropBounding(int) error         { return errNotLinux }
func (otherKernel) clearAmbient() error            { return errNotLinux }
func (otherKernel) noNewPrivs() error              { return errNotLinux }
func (otherKernel) exec(_, _ []string) error       { return errNotLinux }
func (otherKernel) tasks() ([]caps, error)         { return nil, errNotLinux }
func (otherKernel) lastCap() int                   { return 0 }
