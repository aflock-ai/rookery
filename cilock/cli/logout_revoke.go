// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// errNoSelfRevokeRoute is a platform older than the self-revoke route. Logout
// then behaves as it always did (the token is only forgotten) and says so,
// rather than failing every scripted logout against an older appliance.
var errNoSelfRevokeRoute = errors.New("this platform cannot revoke a token on logout yet (an older platform): the token stays valid until it expires; revoke it in the web UI to end it now")

// selfRevoke asks the platform at base to revoke token, the bearer it is sent
// as (judge-api cmd/server/cmd/handlers_credential_self_revoke.go): the
// server-side half of `cilock logout`. It follows no redirect, so the bearer
// never reaches a host it was not sent to. A package variable so a test about
// the local store can stand in for the platform.
var selfRevoke = func(base, token string) error {
	req, err := http.NewRequest(http.MethodPost, base+"/api/credential/self/revoke", nil) //nolint:noctx // bounded by the client timeout
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("the platform did not answer: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
		// Only the route's own answer confirms it: a proxy's or a login
		// page's 200 says nothing about the credential.
		var ans struct {
			Revoked bool `json:"revoked"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&ans) != nil || !ans.Revoked {
			return fmt.Errorf("the platform answered 200 without confirming the revoke")
		}
		return nil
	case http.StatusNotFound:
		return errNoSelfRevokeRoute
	case http.StatusUnauthorized:
		return errRevokeUnauthorized
	default:
		return fmt.Errorf("the platform did not confirm the revoke (HTTP %d)", resp.StatusCode)
	}
}

// errRevokeUnauthorized is a 401 to the revoke. A proxy in front of the
// platform answers it too, so on its own it never confirms the credential is
// dead; logout accepts it only for a token that has also expired.
var errRevokeUnauthorized = errors.New("the platform did not accept the token to revoke it (HTTP 401)")
