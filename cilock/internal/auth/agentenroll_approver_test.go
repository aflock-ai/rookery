// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The expected approver (#25434): the device request names the person who
// may approve, and a delivery approved by anyone else stores nothing, even
// from a platform that did not enforce it.

func TestDeviceEnrollSendsTheBoundApprover(t *testing.T) {
	f := &fakeEnrollPlatform{}
	f.answers = []func(http.ResponseWriter){f.deliver}
	_, _, err := runDeviceEnroll(t, f, EnrollParams{Tenant: devTestTenant, Approver: "Human@Example.com"})
	require.NoError(t, err)
	assert.Equal(t, "Human@Example.com", f.approval.ApproverEmail)
}

func TestDeviceEnrollWithNoApproverSendsNone(t *testing.T) {
	f := &fakeEnrollPlatform{}
	f.answers = []func(http.ResponseWriter){f.deliver}
	_, _, err := runDeviceEnroll(t, f, EnrollParams{})
	require.NoError(t, err)
	approval, ok := f.codeReq["approval"].(map[string]any)
	require.True(t, ok)
	_, present := approval["approver_email"]
	assert.False(t, present, "an unbound request carries no approver field an older platform would refuse")
}

func TestDeviceEnrollRefusesADeliveryApprovedByAnotherPerson(t *testing.T) {
	for name, approver := range map[string]string{"a colleague": "colleague@example.com", "nobody named": ""} {
		t.Run(name, func(t *testing.T) {
			f := &fakeEnrollPlatform{mutate: func(d *agentEnrollDelivery) { d.Email = approver }}
			f.answers = []func(http.ResponseWriter){f.deliver}
			_, _, err := runDeviceEnroll(t, f, EnrollParams{Tenant: devTestTenant, Approver: "human@example.com"})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "human@example.com")
			pending, lookErr := LookupPendingAgent(NormalizeURL(f.url))
			require.NoError(t, lookErr)
			assert.Nil(t, pending, "nothing is stored from another approver's delivery")
		})
	}
}
