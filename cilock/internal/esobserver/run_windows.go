// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package esobserver

import "io"

// Run refuses on Windows: the observer exists on macOS only, and the
// handshake needs a Unix socket pair.
func Run(string, []string, io.Reader, io.Writer, io.Writer) (Observation, error) {
	return Observation{}, ErrUnsupported
}
