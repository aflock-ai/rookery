// Copyright 2025 The Aflock Authors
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

package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/evidenceseal"
	"github.com/aflock-ai/rookery/attestation/log"
)

// LoadPolicy attempts to load a policy from a file path. If the path is not a
// local file and an archivista client is provided, it treats the path as a
// gitoid and attempts to download the policy from the Archivista server.
func LoadPolicy(ctx context.Context, policyPath string, ac *archivista.Client) (dsse.Envelope, error) {
	env, _, err := LoadPolicyStored(ctx, policyPath, ac)
	return env, err
}

// LoadPolicyStored is LoadPolicy that also names the exact bytes the envelope
// was read from: past an algorithm cutoff the policy's own signer counts only
// on a countersign record that binds them (#25825). The envelope is decoded
// from those same bytes.
func LoadPolicyStored(ctx context.Context, policyPath string, ac *archivista.Client) (dsse.Envelope, evidenceseal.Stored, error) {
	policyEnvelope := dsse.Envelope{}

	filePolicy, err := os.Open(policyPath) //nolint:gosec // G304: policyPath is from CLI flags
	if err != nil {
		// A path-shaped argument is a file the operator named, never a gitoid.
		// Asking Archivista for it turns "file not found" into a 404 that hides
		// the real cause. Gitoids carry no path separator.
		if errors.Is(err, fs.ErrNotExist) && pathShaped(policyPath) {
			return policyEnvelope, evidenceseal.Stored{}, fmt.Errorf("policy file not found: %s", policyPath)
		}
		if ac == nil {
			return policyEnvelope, evidenceseal.Stored{}, fmt.Errorf("failed to open policy file: %w", err)
		}
		log.Infof("failed to open policy file, attempting to load from archivista: %v", err)
		return downloadPolicy(ctx, ac, policyPath)
	}

	defer func() {
		if err := filePolicy.Close(); err != nil {
			log.Errorf("failed to close policy file: %v", err)
		}
	}()

	raw, err := io.ReadAll(filePolicy)
	if err != nil {
		return policyEnvelope, evidenceseal.Stored{}, fmt.Errorf("could not read policy file: %w", err)
	}
	// A decoder, as before: the first JSON value is the envelope.
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&policyEnvelope); err != nil {
		return policyEnvelope, evidenceseal.Stored{}, fmt.Errorf("could not unmarshal policy envelope: %w", err)
	}

	return policyEnvelope, evidenceseal.StoredOf(raw), nil
}

// downloadPolicy reads a policy envelope from Archivista by gitoid, decoded
// from the raw bytes DownloadRaw has already checked hash to the gitoid.
func downloadPolicy(ctx context.Context, ac *archivista.Client, gitoid string) (dsse.Envelope, evidenceseal.Stored, error) {
	var env dsse.Envelope
	raw, err := ac.DownloadRaw(ctx, gitoid)
	if err != nil {
		return env, evidenceseal.Stored{}, err
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return env, evidenceseal.Stored{}, fmt.Errorf("decode envelope: %w", err)
	}
	return env, evidenceseal.StoredOf(raw), nil
}

func pathShaped(arg string) bool {
	return strings.ContainsRune(arg, '/') || strings.ContainsRune(arg, filepath.Separator)
}
