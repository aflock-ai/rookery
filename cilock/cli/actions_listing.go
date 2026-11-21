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

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/aflock-ai/rookery/cilock/internal/actionsjson"
)

// actionsOn is the value GitHub Actions sets GITHUB_ACTIONS to.
const actionsOn = "true"

// listingForStdout returns the bytes an envelope listing may print to
// stdout. Outside GitHub Actions they are returned untouched. Under it
// (GITHUB_ACTIONS=true) a signer-chosen keyid or payloadType can carry the
// runner's `##[` workflow-command marker into the log (testifysec/judge#21632),
// so JSON is printed with the marker escaped as `##[`, which
// decodes to the same value. The stored bytes and their gitoid are not
// changed: only the copy printed to the log is. Output that is not JSON
// cannot be escaped safely, so one that holds the marker or `::` anywhere is
// refused: the runner trims whitespace before it parses a command line, and
// matching its trim rules exactly is not worth the risk.
func listingForStdout(data []byte) ([]byte, error) {
	if os.Getenv("GITHUB_ACTIONS") != actionsOn {
		return data, nil
	}
	if json.Valid(data) {
		return actionsjson.Escape(data), nil
	}
	if bytes.Contains(data, []byte("##[")) || bytes.Contains(data, []byte("::")) {
		return nil, fmt.Errorf("refusing to print output that is not JSON and holds a workflow command; write it to a file with --outfile or --outdir")
	}
	return data, nil
}
