// Copyright 2026 The Rookery Contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "resident-p0: linux only")
	os.Exit(2)
}
