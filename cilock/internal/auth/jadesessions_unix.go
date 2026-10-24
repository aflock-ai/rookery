// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build unix

package auth

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// jadeFlushWait bounds the wait for jade's generation lock. A jade writer holds
// it shared across one platform exchange and one STS call, each well under a
// minute; past this the holder is stuck, and logout fails naming the problem
// rather than hanging on it.
var jadeFlushWait = 90 * time.Second

func flushJadeAWSSessionCache(dir string) error {
	if _, err := os.Lstat(filepath.Dir(dir)); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	fd, err := unix.Open(dir+".lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("open the generation lock: %w", err)
	}
	defer unix.Close(fd) //nolint:errcheck // closing releases the lock; nothing to report
	deadline := time.Now().Add(jadeFlushWait)
	for {
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return fmt.Errorf("lock the session cache: %w", err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("a jade exchange held the session cache lock for over %s", jadeFlushWait)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return os.RemoveAll(dir)
}
