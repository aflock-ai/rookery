// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package credguard

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

// A secret can ride in a request body as well as a header: a device code, an
// agent's refresh credential or workload token, a node key's proof, a setup
// secret, an OAuth refresh token or password (#25031, #25004). bodyCredential
// reads the body of a cleartext request to a host that is not loopback and
// refuses one that carries any of them, so a body-secret call site that
// forgets config.RequireSecurePlatformURL still sends nothing in clear.
//
// What a body carries is decided by field name, at any depth, the way
// attestation/redact decides a query parameter: lower-cased with '-' and '_'
// taken out, an exact name or a suffix below, with a value that is neither
// null nor "". An OAuth device authorization request (RFC 8628 3.1: a
// client_id and a scope) is refused too: its answer is the device code, which
// redeems the credential the human approves.

// maxForm bounds how much of a form (or an untyped body that is not JSON)
// bodyCredential reads. A token exchange is a few KiB; a larger form is
// refused rather than half read. A JSON body is decoded as a stream and has
// no cap: an Archivista upload is a JSON envelope of any size.
const maxForm = 1 << 16

// maxDepth bounds how deep a JSON body is walked; deeper is refused.
const maxDepth = 64

// secretFields are the normalized field names whose value is a secret.
var secretFields = map[string]struct{}{
	"devicecode": {}, "proof": {}, "assertion": {}, "password": {}, "passwd": {},
	"secret": {}, "token": {}, "credential": {}, "credentials": {}, "codeverifier": {},
	// cilock's Pushgate setup link redemption (cli/pushgate_redeem.go).
	"setup": {},
}

// secretSuffixes catch the names the list does not spell out:
// refresh_credential, workload_token, client_secret, oidcIdentityToken,
// refresh_token, client_assertion.
var secretSuffixes = []string{"token", "secret", "password", "credential", "proof", "assertion", "devicecode"}

func normalizeField(name string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == '_' {
			return -1
		}
		return r
	}, strings.ToLower(name))
}

func secretField(name string) bool {
	n := normalizeField(name)
	if _, ok := secretFields[n]; ok {
		return true
	}
	for _, s := range secretSuffixes {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

// bodyKind is how a body is read: as a form, as JSON, or sniffed (no content
// type, or text/plain, either of which may be either).
type bodyKind int

const (
	bodyNotScanned bodyKind = iota
	bodyForm
	bodyJSON
	bodySniff
)

func kindOf(contentType string) bodyKind {
	if strings.TrimSpace(contentType) == "" {
		return bodySniff
	}
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		// A bad parameter does not undeclare the type before it.
		mt = strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	}
	switch {
	case mt == "application/x-www-form-urlencoded":
		return bodyForm
	case mt == "application/json" || strings.HasSuffix(mt, "+json"):
		return bodyJSON
	case err != nil || mt == "text/plain":
		return bodySniff
	}
	return bodyNotScanned
}

// bodyCredential refuses a request whose body carries a secret, or that it
// should read and cannot: no GetBody to read a copy through, a read that
// fails, a form too large to read whole, a declared form or JSON body that
// does not parse.
func bodyCredential(req *http.Request) error {
	if req.Body == nil || req.Body == http.NoBody {
		return nil
	}
	kind := kindOf(req.Header.Get("Content-Type"))
	if kind == bodyNotScanned {
		return nil
	}
	refuse := fmt.Errorf("%w: a request body over %q to host %q, which is not loopback; use https", ErrCleartextCredential, req.URL.Scheme, req.URL.Hostname())
	if req.GetBody == nil {
		return refuse
	}
	body, err := req.GetBody()
	if err != nil {
		return refuse
	}
	defer func() { _ = body.Close() }()
	br := bufio.NewReader(body)
	var carries bool
	if kind == bodySniff {
		kind, err = sniff(br)
	}
	if errors.Is(err, io.EOF) {
		err = nil // an empty or all-white-space body
	}
	switch {
	case err != nil:
	case kind == bodyJSON:
		carries, err = jsonCarries(br)
	default:
		carries, err = formCarries(br, kind == bodyForm)
	}
	if err != nil || carries {
		return refuse
	}
	return nil
}

// sniff reads an untyped body as JSON when its first byte that is not white
// space opens an object or an array, and as a form otherwise. Its error is
// the read's, io.EOF for a body that is all white space. More than maxForm
// bytes of white space is an error too: the form read after it would start
// past its own cap.
func sniff(br *bufio.Reader) (bodyKind, error) {
	for range maxForm {
		b, err := br.ReadByte()
		if err != nil {
			return bodySniff, err
		}
		switch b {
		case ' ', '\t', '\r', '\n':
			continue
		case '{', '[':
			_ = br.UnreadByte()
			return bodyJSON, nil
		}
		_ = br.UnreadByte()
		return bodySniff, nil
	}
	return bodySniff, errors.New("unread")
}

// formCarries reads a form. A declared form that does not parse is an error.
// The pairs are read one at a time rather than through url.ParseQuery, which
// drops a whole pair whose value does not unescape: a password with a bare
// '%' in an untyped body would otherwise pass unread.
func formCarries(r io.Reader, declared bool) (bool, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxForm+1))
	if err != nil || len(b) > maxForm {
		return false, errors.New("unread")
	}
	if _, err := url.ParseQuery(string(b)); err != nil && declared {
		return false, err
	}
	var clientID, scope bool
	for _, pair := range strings.FieldsFunc(string(b), func(r rune) bool { return r == '&' || r == ';' }) {
		k, v, _ := strings.Cut(pair, "=")
		if uk, err := url.QueryUnescape(k); err == nil {
			k = uk
		}
		if v == "" {
			continue
		}
		if secretField(k) {
			return true, nil
		}
		clientID = clientID || k == "client_id"
		scope = scope || k == "scope"
	}
	return clientID && scope, nil
}

// jsonCarries decodes one JSON value as a stream and nothing after it.
func jsonCarries(r io.Reader) (bool, error) {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	w := &jsonWalk{dec: dec}
	if _, err := w.value(0); err != nil {
		return false, err
	}
	if w.found || w.clientID && w.scope {
		return true, nil
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return false, errors.New("data after the JSON value")
	}
	return false, nil
}

type jsonWalk struct {
	dec             *json.Decoder
	found           bool
	clientID, scope bool
}

// value reads one value at depth and reports whether it is empty (null or
// ""). It stops reading at the first secret.
func (w *jsonWalk) value(depth int) (empty bool, err error) {
	if depth > maxDepth {
		return false, errors.New("too deep")
	}
	tok, err := w.dec.Token()
	if err != nil {
		return false, err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return tok == nil || tok == "", nil
	}
	for w.dec.More() && !w.found {
		if d == '{' {
			err = w.member(depth)
		} else {
			_, err = w.value(depth + 1)
		}
		if err != nil {
			return false, err
		}
	}
	if w.found {
		return false, nil
	}
	_, err = w.dec.Token() // the closing delimiter
	return false, err
}

// member reads one key and its value in an object at depth.
func (w *jsonWalk) member(depth int) error {
	k, err := w.dec.Token()
	if err != nil {
		return err
	}
	key, _ := k.(string)
	empty, err := w.value(depth + 1)
	if err != nil || empty {
		return err
	}
	w.found = w.found || secretField(key)
	if depth == 0 {
		w.clientID = w.clientID || key == "client_id"
		w.scope = w.scope || key == "scope"
	}
	return nil
}
