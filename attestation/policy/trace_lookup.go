// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package policy

import "context"

type traceLookupKey struct{}

// withTraceLookup carries the verify's companion resolver to the step gate,
// which is shared by the batch and streamed arms and takes no verifyOptions.
func withTraceLookup(ctx context.Context, lookup func(string) ([]byte, bool)) context.Context {
	return context.WithValue(ctx, traceLookupKey{}, lookup)
}

func traceLookupFrom(ctx context.Context) func(string) ([]byte, bool) {
	lookup, _ := ctx.Value(traceLookupKey{}).(func(string) ([]byte, bool))
	return lookup
}
