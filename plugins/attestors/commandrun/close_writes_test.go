// jade:ring local
// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package commandrun

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

// Close-write records reach the wire from the trace's origin, with a digest
// or a reason, and come back from it.
func TestCloseWriteRecordsSurviveTheV02Wire(t *testing.T) {
	rc := New()
	rc.traceOriginNs = 1_000_000
	rc.closeWrites = []closeWriteRecord{
		{path: "/tmp/kmx-zig-cache/h/m.txt", dev: 64769, ino: 9, gen: 7, startNs: 1_000_400, endNs: 1_000_500, digest: sha256.Sum256([]byte("m")), hasDigest: true},
		{path: "/tmp/go-link-1/a.out", dev: 64769, ino: 10, gen: 8, reason: "close-write over cap (99 bytes)"},
	}
	v := rc.ToV02()
	// The signed body is the sectioned encoder's output, not the struct's.
	b, _, err := MarshalV02WithSections(v)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"startNs":400,"endNs":500,"sha256":"`) || !strings.Contains(string(b), `"reason":"close-write over cap (99 bytes)"`) {
		t.Errorf("wire form %s", b)
	}
	var signed V02Predicate
	if err := json.Unmarshal(b, &signed); err != nil {
		t.Fatal(err)
	}
	back := FromV02(&signed).closeWrites
	if len(back) != 2 || !back[0].hasDigest || back[0].digest != sha256.Sum256([]byte("m")) || back[0].startNs != 400 ||
		back[1].hasDigest || back[1].reason == "" || back[1].path != "/tmp/go-link-1/a.out" {
		t.Errorf("round trip %+v", back)
	}
}
