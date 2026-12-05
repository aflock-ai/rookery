// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"fmt"
	"net/http"

	"github.com/aflock-ai/rookery/attestation/credguard"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// cilock never sends a credential over cleartext http to a host that is not
// loopback (#24994). The refusal lives in http.DefaultTransport, which every
// cilock client without a transport of its own uses and every clone of it
// inherits, so it holds for each bearer call site, present or future, and on
// every redirect hop. It is installed here, before any command runs, so the
// program and this package's tests run behind the same transport. There is no
// opt-out, as there was none for the per-site check it backs.
// The same transport refuses a request whose body carries a secret (a device
// code, a refresh credential, a workload token, a proof) to such a host, and a
// device authorization request, whose answer is the device code (#25031).
// config.RequireSecurePlatformURL stays at the call sites that have it: it
// refuses earlier, with a better message.
//
// go-containerregistry does not use http.DefaultTransport: a call that names
// no transport gets remote.DefaultTransport, so that is guarded here too
// (#25004). cilock's own registry calls go through ociattach, which also wraps
// its transport in credguard.Wrap.
func init() {
	if err := credguard.Install(); err != nil {
		panic(err)
	}
	base, ok := remote.DefaultTransport.(*http.Transport)
	if !ok {
		panic(fmt.Sprintf("credential guard: remote.DefaultTransport is %T, not *http.Transport", remote.DefaultTransport))
	}
	remote.DefaultTransport = credguard.Guard(base.Clone())
}
