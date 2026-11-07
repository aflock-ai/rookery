// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build !linux

// Command trfuzzrun is the Linux-only harness for the command-run tracer
// differential fuzzer. It performs real file I/O under a running tracer, which
// only the eBPF and ptrace backends on Linux provide, so there is nothing for
// it to do on another OS. This stub keeps the package building everywhere.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "trfuzzrun runs only on linux")
	os.Exit(1)
}
