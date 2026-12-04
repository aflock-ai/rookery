// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import "github.com/aflock-ai/rookery/attestation/credguard"

// cilock never sends a credential over cleartext http to a host that is not
// loopback (#24994). The refusal lives in http.DefaultTransport, which every
// cilock client without a transport of its own uses and every clone of it
// inherits, so it holds for each bearer call site, present or future, and on
// every redirect hop. It is installed here, before any command runs, so the
// program and this package's tests run behind the same transport. There is no
// opt-out, as there was none for the per-site check it backs.
// config.RequireSecurePlatformURL stays at the call sites that have it: it
// refuses earlier, with a better message, and also guards requests whose secret
// rides in the body.
func init() {
	if err := credguard.Install(); err != nil {
		panic(err)
	}
}
