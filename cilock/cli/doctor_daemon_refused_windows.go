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
	"errors"
	"syscall"
)

// wsaeconnrefused is WSAECONNREFUSED. Winsock reports a refused connect with
// its own errno, which is not syscall.ECONNREFUSED (an invented value on
// Windows), so errors.Is against that constant never matches here.
const wsaeconnrefused = syscall.Errno(10061)

// isConnRefused reports a connect the stack refused: nothing listens.
func isConnRefused(err error) bool {
	return errors.Is(err, wsaeconnrefused) || errors.Is(err, syscall.ECONNREFUSED)
}
