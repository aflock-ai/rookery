// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// A workload agent principal (judge docs/design/planned/agent-workload-identity.md
// §2.4-2.5) holds no credential of its own: it presents the pod's projected
// ServiceAccount token, which the kubelet writes to a file and rotates. cilock
// stores the file's path and reads it at enrollment and at every exchange; the
// token never enters the agent store, a log line or an error.

// workloadTokenMaxBytes bounds the file read; the platform refuses more.
const workloadTokenMaxBytes = 8 << 10

// ReadWorkloadToken reads the projected token at path: an absolute path, a
// non-empty token of at most workloadTokenMaxBytes, surrounding whitespace
// trimmed. Errors name the path, never the contents.
func ReadWorkloadToken(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("workload token file %q is not an absolute path", path)
	}
	f, err := os.Open(path) //nolint:gosec // G304: the operator names the projected token file
	if err != nil {
		return "", fmt.Errorf("read the workload token file %s: %w", path, err)
	}
	defer f.Close() //nolint:errcheck // read-only
	raw, err := io.ReadAll(io.LimitReader(f, workloadTokenMaxBytes+1))
	if err != nil {
		return "", fmt.Errorf("read the workload token file %s: %w", path, err)
	}
	if len(raw) > workloadTokenMaxBytes {
		return "", fmt.Errorf("the workload token file %s is larger than %d bytes", path, workloadTokenMaxBytes)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", fmt.Errorf("the workload token file %s is empty", path)
	}
	if strings.ContainsAny(token, " \t\r\n") {
		return "", errors.New("the workload token file holds more than one token")
	}
	return token, nil
}

// workloadEnrollPreflight checks a workload enrollment's parameters and reads
// the token, before any request: the platform verifies the token against the
// allowlist entry of the named tenant, so a tenant is required, and one
// request is one tier.
func workloadEnrollPreflight(params EnrollParams) (string, error) {
	if params.DeviceKey != nil {
		return "", errors.New("a workload principal holds no device key: pass --workload-token-file or --device-key, not both")
	}
	if params.Tenant == "" {
		return "", errors.New("a workload enrollment must name its --tenant: the platform verifies the token against that organization's issuer")
	}
	token, err := ReadWorkloadToken(params.WorkloadTokenFile)
	if err != nil {
		return "", err
	}
	if err := AgentStoreAdmitsWorkload(); err != nil {
		return "", err
	}
	return token, nil
}
