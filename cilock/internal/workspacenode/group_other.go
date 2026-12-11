// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build !unix

package workspacenode

import "errors"

// errNoGroups: a compute node is Linux; elsewhere no cache is handed over.
var errNoGroups = errors.New("file groups are a unix notion: no module cache is handed over here")

// groupOf is p's group (unix only).
func groupOf(string) (uint32, error) { return 0, errNoGroups }

// foreignGroup is the first entry under dir outside gid (unix only).
func foreignGroup(string, uint32) (string, error) { return "", errNoGroups }
