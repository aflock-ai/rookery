// Copyright 2026 The Rookery Contributors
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

package ebpf

import (
	"os"
	"time"
)

// settleWindowFor is the full window off Linux: the granularity probe needs
// O_TMPFILE, and nothing else here measures a filesystem's timestamp step.
func settleWindowFor(*os.File, os.FileInfo) time.Duration { return SettleWindow }
