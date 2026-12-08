// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

// jade:ring local

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/plugins/attestors/material"
	"github.com/stretchr/testify/require"
)

// sidecarRun runs the default compact build over a one-file input. material
// retention is on, as the flag default makes it, and explicit stands for the
// operator typing --material-manifest.
func sidecarRun(t *testing.T, budget string, explicit bool, mutate func(*options.RunOptions)) (options.RunSummary, *material.Attestor, attestation.Collection, cryptoutil.Signer, string) {
	t.Helper()
	inventoryProfile(t, "compact", budget)
	ro, signer, _ := inventoryRunFixture(t)
	ro.MaterialManifest, ro.MaterialManifestExplicit = true, explicit
	if mutate != nil {
		mutate(&ro)
	}
	stdout, stderr, err := inventoryCapture(t, func() error {
		return runRun(t.Context(), ro, []string{"sh", "-c", "printf output > product"}, nil, nil, signer)
	})
	require.NoError(t, err)
	var summary options.RunSummary
	require.NoError(t, json.Unmarshal(stdout, &summary))
	st := inventoryStatement(t, summary.OutFile, signer)
	var col attestation.Collection
	require.NoError(t, json.Unmarshal(st.Predicate, &col))
	var mat *material.Attestor
	for _, a := range col.Attestations {
		if a.Type == material.Type {
			mat = a.Attestation.(*material.Attestor)
		}
	}
	require.NotNil(t, mat)
	return summary, mat, col, signer, stderr
}

func materialInventory(t *testing.T, s options.RunSummary) options.RunInventory {
	t.Helper()
	for _, inv := range s.Inventories {
		if inv.Kind == "material" {
			return inv
		}
	}
	t.Fatal("no material inventory in the run summary")
	return options.RunInventory{}
}

// The default build never discards material details: a capture inside the
// budget travels inline in the signed collection.
func TestRunMaterialSidecarInlineWithinBudget(t *testing.T) {
	summary, mat, _, _, stderr := sidecarRun(t, "131072", false, nil)
	require.Nil(t, mat.InventoryReference(), "no reference: the leaves are inline")
	require.Len(t, mat.Leaves(), 1)
	inv := materialInventory(t, summary)
	require.Equal(t, "inline", inv.State)
	require.Empty(t, inv.Path)
	require.NoFileExists(t, summary.OutFile+"-material-inventory.json")
	require.NotContains(t, stderr, "omitted")
	require.NotContains(t, stderr, "not retained")
}

// Over the budget the details move to a complete signed companion whose digest
// is the one the signed collection names, and whose entries rebuild its root.
func TestRunMaterialSidecarCompanionOverBudget(t *testing.T) {
	summary, mat, col, signer, stderr := sidecarRun(t, "1", false, nil)
	ref := mat.InventoryReference()
	require.NotNil(t, ref)
	require.Equal(t, "detached", ref.State)
	require.Empty(t, mat.Leaves())
	inv := materialInventory(t, summary)
	require.Equal(t, summary.OutFile+"-material-inventory.json", inv.Path)
	require.Contains(t, stderr, inv.Path)
	require.Contains(t, stderr, "(not uploaded)", "offline: the companion stays local and the summary says so")
	require.False(t, inv.Uploaded)

	companion := inventoryStatement(t, inv.Path, signer)
	require.Equal(t, fileinventory.Type, companion.PredicateType)
	sum := sha256.Sum256(companion.Predicate)
	require.Equal(t, hex.EncodeToString(sum[:]), ref.Digest, "the companion is the exact bytes the envelope commits to")
	entries, err := fileinventory.Verify(ref, companion.Predicate, "material", mat.MerkleRoot, mat.TreeSize)
	require.NoError(t, err, "the companion rebuilds the signed material root")
	require.Len(t, entries, 1)

	lookup := func(d string) ([]byte, bool) { return companion.Predicate, d == ref.Digest }
	require.NoError(t, col.ResolveInventories(lookup, "material"))

	tampered := bytes.Replace(companion.Predicate, []byte(`"path":"input"`), []byte(`"path":"inpuT"`), 1)
	require.NotEqual(t, companion.Predicate, tampered)
	for name, body := range map[string][]byte{"tampered": tampered, "truncated": companion.Predicate[:len(companion.Predicate)/2]} {
		var c attestation.Collection
		require.NoError(t, json.Unmarshal(mustJSON(t, col), &c))
		require.Error(t, c.ResolveInventories(func(string) ([]byte, bool) { return body, true }, "material"), name)
	}
	var missing attestation.Collection
	require.NoError(t, json.Unmarshal(mustJSON(t, col), &missing))
	require.ErrorIs(t, missing.ResolveInventories(func(string) ([]byte, bool) { return nil, false }, "material"), attestation.ErrInventoryNotResolved)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}

// An explicit --material-manifest keeps asking for the companion file, as the
// sandbox and release flows that name it expect, however small the capture.
func TestRunMaterialSidecarExplicitFlagAlwaysCompanion(t *testing.T) {
	summary, mat, _, _, _ := sidecarRun(t, "131072", true, nil)
	require.Equal(t, "detached", mat.InventoryReference().State)
	require.FileExists(t, summary.OutFile+"-material-inventory.json")
}

// Omission is reachable only by the explicit opt-out.
func TestRunMaterialSidecarOmittedOnlyByOptOut(t *testing.T) {
	summary, mat, _, _, stderr := sidecarRun(t, "131072", false, func(ro *options.RunOptions) { ro.MaterialManifest = false })
	require.Equal(t, "omitted", mat.InventoryReference().State)
	require.Equal(t, "omitted", materialInventory(t, summary).State)
	require.Contains(t, stderr, "not retained")
}

func TestRunMaterialSidecarEmptyCaptureIsNotOmitted(t *testing.T) {
	inventoryProfile(t, "compact", "1")
	ro, signer, _ := inventoryRunFixture(t)
	require.NoError(t, os.Remove(filepath.Join(ro.WorkingDir, "input")))
	ro.MaterialManifest = true
	stdout, _, err := inventoryCapture(t, func() error { return runRun(t.Context(), ro, []string{"true"}, nil, nil, signer) })
	require.NoError(t, err)
	var summary options.RunSummary
	require.NoError(t, json.Unmarshal(stdout, &summary))
	require.Equal(t, "empty", materialInventory(t, summary).State)
}

// With Archivista enabled and upload consent (the default), the companion is
// stored before the collection so it is retrievable by gitoid beside it; with
// consent off it stays local.
func TestRunMaterialSidecarUpload(t *testing.T) {
	for _, upload := range []bool{true, false} {
		t.Run(fmt.Sprintf("upload=%v", upload), func(t *testing.T) {
			var order []string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var env dsse.Envelope
				if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
					w.WriteHeader(400)
					return
				}
				var st intoto.Statement
				if err := json.Unmarshal(env.Payload, &st); err != nil {
					w.WriteHeader(400)
					return
				}
				order = append(order, st.PredicateType)
				_, _ = fmt.Fprintf(w, `{"gitoid":"stored-%d"}`, len(order))
			}))
			defer srv.Close()
			summary, mat, _, _, stderr := sidecarRun(t, "1", false, func(ro *options.RunOptions) {
				ro.UploadInventories = upload
				ro.NoDefaultAttestors = []string{"product"}
				ro.ArchivistaOptions = options.ArchivistaOptions{Enable: true, Url: srv.URL}
			})
			require.Equal(t, "detached", mat.InventoryReference().State)
			inv := materialInventory(t, summary)
			require.FileExists(t, inv.Path, "the companion is always kept locally")
			if upload {
				require.Equal(t, []string{fileinventory.Type, attestation.CollectionType}, order)
				require.True(t, inv.Uploaded)
				require.NotEmpty(t, inv.Gitoid)
				require.Contains(t, stderr, "inventory uploaded: "+inv.Gitoid)
				return
			}
			require.Equal(t, []string{attestation.CollectionType}, order)
			require.False(t, inv.Uploaded)
			require.Contains(t, stderr, "(not uploaded)")
		})
	}
}

// With no --outfile the signed collection stays on stdout even when the run
// produces a companion, so pipes and CI steps keep working. The companion goes
// to the evidence directory and its digest is what the piped collection names.
func TestRunMaterialSidecarNoOutfileKeepsCollectionOnStdout(t *testing.T) {
	inventoryProfile(t, "compact", "131072")
	ro, signer, _ := inventoryRunFixture(t)
	ro.OutFilePath, ro.OutputFormat = "", "text"
	ro.MaterialManifest, ro.MaterialManifestExplicit = true, true
	stdout, stderr, err := inventoryCapture(t, func() error {
		return runRun(t.Context(), ro, []string{"true"}, nil, nil, signer)
	})
	require.NoError(t, err)

	var env dsse.Envelope
	require.NoError(t, json.Unmarshal(stdout, &env), "stdout is exactly the signed collection envelope")
	verifier, err := signer.Verifier()
	require.NoError(t, err)
	_, err = env.Verify(dsse.VerifyWithVerifiers(verifier))
	require.NoError(t, err)
	var st intoto.Statement
	require.NoError(t, json.Unmarshal(env.Payload, &st))
	require.Equal(t, attestation.CollectionType, st.PredicateType)
	var col attestation.Collection
	require.NoError(t, json.Unmarshal(st.Predicate, &col))
	var ref *fileinventory.Reference
	for _, a := range col.Attestations {
		if a.Type == material.Type {
			ref = a.Attestation.(*material.Attestor).InventoryReference()
		}
	}
	require.NotNil(t, ref)
	require.Equal(t, "detached", ref.State)

	dirs, err := filepath.Glob(filepath.Join(os.Getenv("CILOCK_STATE_DIR"), "evidence", "run-*"))
	require.NoError(t, err)
	require.Len(t, dirs, 1)
	companionPath := filepath.Join(dirs[0], "attestation.json-material-inventory.json")
	companion := inventoryStatement(t, companionPath, signer)
	sum := sha256.Sum256(companion.Predicate)
	require.Equal(t, hex.EncodeToString(sum[:]), ref.Digest, "the piped collection names the companion's digest")
	require.Contains(t, stderr, companionPath)
	require.Contains(t, stderr, "sha256:"+ref.Digest)
	kept, err := os.ReadFile(filepath.Join(dirs[0], "attestation.json"))
	require.NoError(t, err)
	require.Equal(t, string(stdout), string(kept), "the private copy is the same bytes as stdout")
}
