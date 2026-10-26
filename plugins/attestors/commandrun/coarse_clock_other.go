// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

//go:build !linux

package commandrun

import "time"

// coarseNow has no coarse clock to read here; the zero Time makes the fine
// start reading decide, as it did before.
func coarseNow() time.Time { return time.Time{} }
