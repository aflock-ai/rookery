// jade:ring local

//go:build !(js && wasm)

package main

import (
	"os"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/testhome"
)

// TestMain isolates the cilock credential store for these tests and runs
// them behind the egress guard (testhome, #11258).
func TestMain(m *testing.M) {
	os.Exit(testhome.Main(m))
}
