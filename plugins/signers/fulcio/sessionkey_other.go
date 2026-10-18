// Copyright 2026 The Aflock Authors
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

package fulcio

import (
	"errors"
	"os"
)

// checkSessionKeyOwner: the session key is the ALPS 2 Linux binding (B7). No
// other platform has a launcher that produces one, so refuse rather than skip
// an ownership check this platform cannot perform.
func checkSessionKeyOwner(os.FileInfo) error {
	return errors.New("session keys are supported on unix hosts only")
}
