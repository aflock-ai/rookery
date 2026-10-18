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

package cilockd

// NotifyReady is a no-op off unix: there is no NOTIFY_SOCKET. On Windows the
// service host reports SERVICE_RUNNING to the SCM once the listener is bound
// (docs/design/cilockd/windows.md W03), so an inherited NOTIFY_SOCKET is never
// read there.
func NotifyReady() error { return nil }
