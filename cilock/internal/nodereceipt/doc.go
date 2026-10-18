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

// Package nodereceipt turns one ALPS 2 launch into its launch-boundary/v1
// receipt: it assembles the statement from what the node measured, signs it
// with the node key and the platform TSA, and stores it on the platform
// (plan docs/design/planned/alps2-linux-v5.md, section 7.2 row C6 and
// Appendix B). Every step refuses rather than emit a receipt it cannot stand
// behind: no unstamped envelope, no digest of a name instead of bytes, no
// gitoid the platform computed over bytes other than the ones signed.
package nodereceipt
