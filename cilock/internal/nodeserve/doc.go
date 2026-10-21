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

// Package nodeserve assembles the ALPS 2 node's launch server from the node
// packages: the enrolled TPM key, the platform TSA, systemd and the receipt
// upload. It is a library so any entry point can host the node role: today
// `cilock node serve`, later the cilockd node role. It assumes nothing about
// the process it runs in beyond the uid it serves as.
package nodeserve
