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

//go:build unix

package fulcio

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// checkSessionKeyOwner refuses a key file owned by another uid: a 0600 file
// someone else owns is one they can rewrite, so the key that signs would be
// theirs to choose.
func checkSessionKeyOwner(fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read the file owner")
	}
	if euid := os.Geteuid(); int64(st.Uid) != int64(euid) {
		return fmt.Errorf("owned by uid %d, not by the signing uid %d", st.Uid, euid)
	}
	return nil
}
