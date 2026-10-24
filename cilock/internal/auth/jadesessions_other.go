// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build !unix

package auth

// jade caches agent AWS sessions only on unix, so there is nothing to flush.
func flushJadeAWSSessionCache(string) error { return nil }
