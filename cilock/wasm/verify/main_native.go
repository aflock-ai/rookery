//go:build !(js && wasm)

// FIPS mode as cilock itself runs. js/wasm cannot (Go panics at init), so
// the directive lives in the native build only.
//go:debug fips140=on

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/aflock-ai/rookery/cilock/internal/actionsjson"
)

// The native build runs the same verifyCore from the command line, for the
// differential test against `cilock verify` and the wasm build:
//
//	verify-wasm POLICY PUBKEY COMMIT ATTESTATION...
//	verify-wasm check POLICY OWNERPUBKEY
func main() {
	if len(os.Args) == 4 && os.Args[1] == "check" {
		res := checkCore(context.Background(), readArg(os.Args[2]), readArg(os.Args[3]))
		_ = json.NewEncoder(actionsjson.NewWriter(os.Stdout)).Encode(res)
		if !res.Enforceable {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 5 {
		fmt.Fprintln(os.Stderr, "usage: verify-wasm POLICY PUBKEY COMMIT ATTESTATION...")
		os.Exit(2)
	}
	var atts [][]byte
	for _, p := range os.Args[4:] {
		atts = append(atts, readArg(p))
	}
	res := verifyCore(context.Background(), readArg(os.Args[1]), readArg(os.Args[2]), atts, os.Args[3])
	_ = json.NewEncoder(actionsjson.NewWriter(os.Stdout)).Encode(res)
	if !res.Passed {
		os.Exit(1)
	}
}

func readArg(p string) []byte {
	b, err := os.ReadFile(p) //nolint:gosec // G304: paths are the operator's arguments
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	return b
}
