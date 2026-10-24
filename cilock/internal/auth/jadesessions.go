// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"fmt"
	"os"
	"path/filepath"
)

// JADE'S AWS SESSION CACHE IS DERIVED FROM THE AGENT CREDENTIAL, SO ENDING
// THE CREDENTIAL ENDS THE CACHE. `jade agent aws` (the credential_process the
// AWS CLI runs) exchanges this store's refresh credential for an STS session
// and caches the session per user, so separate aws calls share one exchange
// (judge: jade/cmd/agent_aws_cache_unix.go, design doc
// docs/design/planned/agent-credential-cache.md, decision 5). A logout that
// left those files behind would leave a live session readable by every
// process running as this user until it expired.
//
// The layout below is a contract with that file and must change with it:
//
//	<os.UserCacheDir()>/jade/aws/sessions/       one file per cached session
//	<os.UserCacheDir()>/jade/aws/sessions.lock   the generation lock
//
// Writers hold the generation lock shared across an exchange and its write; a
// flush takes it exclusive, so a session exchanged before the flush cannot be
// written back after it.

// JadeAWSSessionCacheDir is where jade caches agent AWS sessions.
func JadeAWSSessionCacheDir() (string, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("resolve user cache dir: %w", err)
	}
	return filepath.Join(cache, "jade", "aws", "sessions"), nil
}

// FlushJadeAWSSessions removes every cached jade AWS session. A machine that
// never ran jade has nothing to remove and no directory is created for it.
func FlushJadeAWSSessions() error {
	dir, err := JadeAWSSessionCacheDir()
	if err != nil {
		return err
	}
	if err := flushJadeAWSSessionCache(dir); err != nil {
		return fmt.Errorf("could not delete jade's cached AWS sessions in %s: %w; they stay usable by this user until they expire, so run `jade agent aws --flush`", dir, err)
	}
	return nil
}
