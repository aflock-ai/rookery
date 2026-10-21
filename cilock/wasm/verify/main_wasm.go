//go:build js && wasm

package main

import (
	"context"
	"encoding/json"
	"syscall/js"
)

// cilockVerify(policyJSON, publicKeyPEM, [attestationJSON...], commit) -> Promise<Result>
//
// Strings in, a JSON-shaped object out. The work runs on its own goroutine and
// the call returns a Promise at once, so the event loop stays free (the same
// shape as jade/factory/edge/git/async.go).
func cilockVerify(_ js.Value, args []js.Value) any {
	handler := js.FuncOf(func(_ js.Value, p []js.Value) any {
		resolve := p[0]
		go func() {
			res := Result{Error: "cilockVerify(policy, publicKey, attestations[], commit) needs four arguments"}
			if len(args) == 4 && args[2].Type() == js.TypeObject {
				atts := make([][]byte, args[2].Length())
				for i := range atts {
					atts[i] = []byte(args[2].Index(i).String())
				}
				res = verifyCore(context.Background(), []byte(args[0].String()), []byte(args[1].String()), atts, args[3].String())
			}
			out, _ := json.Marshal(res)
			resolve.Invoke(js.Global().Get("JSON").Call("parse", string(out)))
		}()
		return nil
	})
	defer handler.Release()
	return js.Global().Get("Promise").New(handler)
}

// cilockCheckPolicy(policyJSON, ownerPublicKeyPEM) -> Promise<CheckResult>
func cilockCheckPolicy(_ js.Value, args []js.Value) any {
	handler := js.FuncOf(func(_ js.Value, p []js.Value) any {
		resolve := p[0]
		go func() {
			res := CheckResult{Errors: []string{"cilockCheckPolicy(policy, publicKey) needs two arguments"}}
			if len(args) == 2 {
				res = checkCore(context.Background(), []byte(args[0].String()), []byte(args[1].String()))
			}
			out, _ := json.Marshal(res)
			resolve.Invoke(js.Global().Get("JSON").Call("parse", string(out)))
		}()
		return nil
	})
	defer handler.Release()
	return js.Global().Get("Promise").New(handler)
}

func main() {
	js.Global().Set("cilockVerify", js.FuncOf(cilockVerify))
	js.Global().Set("cilockCheckPolicy", js.FuncOf(cilockCheckPolicy))
	select {}
}
