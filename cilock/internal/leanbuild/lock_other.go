// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build !unix

package leanbuild

import "fmt"

// lockFile has no cross-process lock off unix. The Lean differential tests
// do not run there (no lake in those jobs), so refuse rather than build
// unlocked.
func lockFile(path string) (func(), error) {
	return nil, fmt.Errorf("no cross-process lock for %s on this platform", path)
}
