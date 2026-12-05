// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

// chooseSignerGuide is the page a team signing with a key in a masked CI
// variable is sent to (#24734). It must carry the migration to keyless
// signing and describe the weakSigners report verify prints, in the words the
// code uses, so the page cannot drift from the report it explains.
const chooseSignerGuide = "../../site/docs/guides/choose-a-signer.md"

func TestChooseSignerGuideDocumentsMaskedKeyMigration(t *testing.T) {
	raw, err := os.ReadFile(chooseSignerGuide)
	if err != nil {
		t.Fatalf("read %s: %v", chooseSignerGuide, err)
	}
	page := string(raw)

	const heading = "## Move off a key in a masked CI variable"
	i := strings.Index(page, heading)
	if i < 0 {
		t.Fatalf("%s has no %q section", chooseSignerGuide, heading)
	}
	section := page[i+len(heading):]
	if j := strings.Index(section, "\n## "); j >= 0 {
		section = section[:j]
	}

	// The verdict field, its keys and both kinds, read from the types, not
	// retyped here.
	weakField, ok := reflect.TypeOf(VerifyVerdict{}).FieldByName("WeakSigners")
	if !ok {
		t.Fatal("VerifyVerdict has no WeakSigners field")
	}
	want := []string{
		"`" + strings.Split(weakField.Tag.Get("json"), ",")[0] + "`",
		"`" + weakKindRawKey + "`",
		"`" + weakKindLongLivedCert + "`",
		fmt.Sprintf("%d hours", int(shortLivedCertMax.Hours())),
		"aud: sigstore",
		"id-token: write",
		"--signer-file-",
		"`-k`",
	}
	example, err := json.Marshal(WeakSignerStep{Step: "s", Signers: []WeakSigner{{KeyID: "k", Kind: weakKindRawKey}}})
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(example, &keys); err != nil {
		t.Fatal(err)
	}
	mentions := func(w string) {
		if !strings.Contains(section, w) {
			t.Errorf("%s section %q does not mention %s", chooseSignerGuide, heading, w)
		}
	}
	for _, w := range want {
		mentions(w)
	}
	for k := range keys {
		mentions(`"` + k + `"`)
	}
	var signer map[string]json.RawMessage
	var signers []json.RawMessage
	if err := json.Unmarshal(keys["signers"], &signers); err != nil || len(signers) != 1 {
		t.Fatalf("signers: %v", err)
	}
	if err := json.Unmarshal(signers[0], &signer); err != nil {
		t.Fatal(err)
	}
	for k := range signer {
		mentions(`"` + k + `"`)
	}
}
