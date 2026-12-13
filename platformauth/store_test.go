// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package platformauth

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNormalizeURL(t *testing.T) {
	assert.Equal(t, "https://p.example.com", NormalizeURL("https://p.example.com/"))
	assert.Equal(t, "https://p.example.com", NormalizeURL("  https://p.example.com  "))
}

func TestCapabilities_FailClosed(t *testing.T) {
	var nilCaps Capabilities
	assert.False(t, nilCaps.Has(CapCanPinTrust), "nil capability set must report false")
	empty := NewCapabilities()
	assert.False(t, empty.Has(CapCanPinTrust), "empty capability set must report false")
}
