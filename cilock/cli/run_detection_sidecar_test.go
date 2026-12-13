// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDetectionSidecarIsOptIn is #24940 item 8: `cilock run -o x.json` also
// wrote x.json.detection.json, and a glob upload of *.json posted it to
// Archivista. The sidecar is written only with CILOCK_DETECTION_SIDECAR=1.
func TestDetectionSidecarIsOptIn(t *testing.T) {
	for _, tc := range []struct {
		name, env string
		written   bool
	}{
		{"unset", "", false},
		{"other value", "true", false},
		{"opted in", "1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(detectionSidecarEnv, tc.env)
			out := filepath.Join(t.TempDir(), "x.json")
			require.NoError(t, emitDetectionSidecar(out, []string{"go", "build", "./..."}, false))
			_, err := os.Stat(out + ".detection.json")
			if tc.written {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

// TestDetectionSidecarPathIsNotTouched (review round 3): a default run never
// removes or rewrites what is at <outfile>.detection.json. The path can hold
// another run's signed envelope (cilock run -o build.json.detection.json).
func TestDetectionSidecarPathIsNotTouched(t *testing.T) {
	out := filepath.Join(t.TempDir(), "y.json")
	envelope := []byte(`{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]}`)
	require.NoError(t, os.WriteFile(out+".detection.json", envelope, 0o400))
	t.Setenv(detectionSidecarEnv, "")
	require.NoError(t, emitDetectionSidecar(out, []string{"go", "build", "./..."}, false))
	got, err := os.ReadFile(out + ".detection.json")
	require.NoError(t, err)
	assert.Equal(t, envelope, got)
}
