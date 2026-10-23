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

// Package platformfulcio is the one place cilock builds a Fulcio signer
// provider in Go rather than through the signer registry.
//
// The platform's ingress serves Fulcio's REST API, not its gRPC API: a gRPC
// client fails the handshake there ("missing selected ALPN property"). The
// registry's use-http option already defaults to true, so plain `cilock run`
// speaks HTTP; fulcio.New, by contrast, defaults to gRPC. Every direct
// construction goes through Provider so none of them can fall back to gRPC
// again (TestNoOtherFulcioConstruction holds the rest of cilock to it).
package platformfulcio

import "github.com/aflock-ai/rookery/plugins/signers/fulcio"

// Provider is fulcio.New(opts...) speaking Fulcio's HTTP API. HTTP is applied
// after opts, so no option can turn it off.
func Provider(opts ...fulcio.Option) fulcio.FulcioSignerProvider {
	return fulcio.New(append(append([]fulcio.Option(nil), opts...), fulcio.WithUseHTTP(true))...)
}
