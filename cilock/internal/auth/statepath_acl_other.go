// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build !windows

package auth

// checkStateDirectoryACL is the Windows DACL check. Elsewhere the owner-only
// mode check in cilockStateDirectory is the access control, so there is nothing
// further to verify (#11672).
func checkStateDirectoryACL(string) error { return nil }
