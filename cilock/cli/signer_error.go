// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"errors"
	"fmt"
)

func onlyOneSignerError() error {
	return errors.New("only one signer is supported; choose one --signer-* source, or pass --countersign to sign with all of them. " +
		"If this happened after `cilock login` while using a local key, pass --platform-url \"\" " +
		"for a fully offline command or run `cilock logout` before retrying")
}

// checkSignerCount enforces the signer-count contract for run and sign.
// Without --countersign exactly one signer must resolve, as it always has.
// With it at least two must: an operator who asked for a countersignature and
// got a single signature (no login, no CI identity, a missing --signer-* flag)
// would otherwise ship an envelope their policy rejects, or worse, one a weaker
// policy accepts without the second signer they meant to add.
func checkSignerCount(n int, countersign bool) error {
	switch {
	case n == 0:
		return errors.New("no signers found")
	case countersign && n < 2:
		return fmt.Errorf("--countersign needs at least two signers but only %d resolved; "+
			"add a --signer-* source, or with --platform-url run `cilock login` (or run in CI with an OIDC identity) so the platform keyless certificate signs too", n)
	case !countersign && n > 1:
		return onlyOneSignerError()
	}
	return nil
}
