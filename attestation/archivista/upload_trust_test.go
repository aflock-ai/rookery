// jade:ring local

// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

package archivista

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The upload trust check (#25156): StoreChecked asks on the upload itself and
// returns the server's answer; Store never asks.

func trustServer(t *testing.T, reply string, asked *[]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*asked = append(*asked, r.Header.Get(UploadTrustHeader))
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(srv.Close)
	return srv
}

var trustEnv = dsse.Envelope{Payload: []byte(`{}`), PayloadType: "test"}

func TestStoreChecked_AsksAndReturnsTheAnswer(t *testing.T) {
	var asked []string
	srv := trustServer(t, `{"gitoid":"g1","trust":{"version":1,"state":"REJECTED"}}`, &asked)

	gitoid, trust, err := New(srv.URL).StoreChecked(context.Background(), trustEnv)
	require.NoError(t, err)
	assert.Equal(t, "g1", gitoid)
	require.NotNil(t, trust)
	assert.Equal(t, UploadTrust{Version: 1, State: UploadTrustRejected}, *trust)
	assert.Equal(t, []string{UploadTrustHeaderV1}, asked)
}

func TestStoreChecked_AnOlderServerAnswersNothing(t *testing.T) {
	var asked []string
	srv := trustServer(t, `{"gitoid":"g1"}`, &asked)

	gitoid, trust, err := New(srv.URL).StoreChecked(context.Background(), trustEnv)
	require.NoError(t, err)
	assert.Equal(t, "g1", gitoid)
	assert.Nil(t, trust, "no trust field is no answer, never a verdict")
}

func TestStore_NeverAsksAndIgnoresAnUnaskedAnswer(t *testing.T) {
	var asked []string
	srv := trustServer(t, `{"gitoid":"g1","trust":{"version":1,"state":"VERIFIED"}}`, &asked)

	gitoid, err := New(srv.URL).Store(context.Background(), trustEnv)
	require.NoError(t, err)
	assert.Equal(t, "g1", gitoid)
	assert.Equal(t, []string{""}, asked, "Store sends no trust header")
}

func TestStoreChecked_AnAnswerItCannotReadIsNoAnswerAndKeepsTheUpload(t *testing.T) {
	for _, trust := range []string{
		`{"version":2,"state":"VERIFIED"}`,
		`{"version":1,"state":"MAYBE"}`,
		`{"version":"1","state":"VERIFIED"}`,
		`"VERIFIED"`,
		`[1,2]`,
	} {
		var asked []string
		srv := trustServer(t, `{"gitoid":"g1","trust":`+trust+`}`, &asked)
		client := New(srv.URL)

		gitoid, got, err := client.StoreChecked(context.Background(), trustEnv)
		require.NoError(t, err, "trust %s failed the upload", trust)
		assert.Equal(t, "g1", gitoid)
		assert.Nil(t, got, "trust %s read as an answer", trust)

		gitoid, err = client.Store(context.Background(), trustEnv)
		require.NoError(t, err, "trust %s failed a plain Store", trust)
		assert.Equal(t, "g1", gitoid)
	}
}

func TestStoreChecked_AFailedUploadCarriesNoAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"gitoid":"g1","trust":{"version":1,"state":"VERIFIED"}}`))
	}))
	t.Cleanup(srv.Close)

	_, trust, err := New(srv.URL).StoreChecked(context.Background(), trustEnv)
	require.Error(t, err)
	assert.Nil(t, trust)
}
