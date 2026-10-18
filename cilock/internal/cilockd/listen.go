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

package cilockd

import (
	"context"
	"encoding/json"
	"net"
)

// RefusalError carries a start-time refusal to the CLI, which prints it.
type RefusalError struct{ Refusal *Refusal }

func (e *RefusalError) Error() string {
	b, _ := json.Marshal(e.Refusal)
	return "cilockd-refusal: " + string(b)
}

// ValidateListen admits exactly ListenAddr. §11.2 refuses any address that is
// not a loopback IP literal; this phase is stricter and also refuses other
// loopback literals and other ports, because the client, the Host guard, and
// the Origin guard all assume 127.0.0.1:7717 and a --user install (§11.5,
// which picks a per-user port) does not exist yet.
func ValidateListen(addr string) error {
	if addr == ListenAddr {
		return nil
	}
	return &RefusalError{newRefusal(CodeListenNotLoopback, "listener", ActorOperator,
		"cilockd binds only "+ListenAddr+"; fix --listen or CILOCKD_LISTEN. A non-loopback bind is refused, never served",
		map[string]string{"listen": addr})}
}

// Listen validates addr and binds it with SO_REUSEADDR cleared (unix) or
// SO_EXCLUSIVEADDRUSE set (windows), so a squatter on the port is a bind error
// on every platform (§11.2 "Collision is a hard failure").
func Listen(ctx context.Context, addr string) (net.Listener, error) {
	if err := ValidateListen(addr); err != nil {
		return nil, err
	}
	return bind(ctx, addr)
}

func bind(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: listenControl}
	return lc.Listen(ctx, "tcp4", addr)
}
