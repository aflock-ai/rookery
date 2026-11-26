// jade:ring local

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

package pipinstall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func scanInit(t *testing.T, body string) *InstalledFileAnalysis {
	t.Helper()
	path := filepath.Join(t.TempDir(), "__init__.py")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &InstalledFileAnalysis{}
	scanInitFile(path,
		[]string{"sys.meta_path", "atexit.register", "codecs.register"},
		[]string{"subprocess.", "os.system(", "os.popen("},
		[]string{"socket.", "urllib.", "requests."}, a)
	return a
}

// A line past bufio.MaxScanTokenSize (64 KiB) used to end the scan silently,
// so a package could hide subprocess and network calls behind one long line.
func TestScanInitFileSeesCallsAfterLongLine(t *testing.T) {
	long := "# " + strings.Repeat("x", 100*1024) + "\n"
	a := scanInit(t, long+"subprocess.run(['sh'])\nsocket.create_connection(('h', 1))\n")
	if len(a.SubprocessInInit) != 1 || len(a.NetworkInInit) != 1 {
		t.Fatalf("calls after a 100 KiB line not seen: subprocess=%v network=%v", a.SubprocessInInit, a.NetworkInInit)
	}
}

// A line too long to scan at all is recorded, never dropped: the file was
// not fully read, and the attestation says so.
func TestScanInitFileRecordsUnscannableFile(t *testing.T) {
	huge := strings.Repeat("x", maxInitLine+1) + "\nsubprocess.run(['sh'])\n"
	a := scanInit(t, huge)
	if len(a.SuspiciousImports) != 1 || !strings.Contains(a.SuspiciousImports[0], "not fully scanned") {
		t.Fatalf("unscannable __init__.py not recorded: %v", a.SuspiciousImports)
	}
}
