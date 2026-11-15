// jade:ring local

package policy

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLazyStepModeNamesTheModeAndWhy(t *testing.T) {
	defer lazyInputEnabled.Store(false)
	plain := []RegoPolicy{{Name: "p", Module: []byte("package p\ndeny[m] { input.exitcode != 0; m := \"x\" }\n")}}
	with := []RegoPolicy{{Name: "w", Module: []byte("package w\ndeny[m] { x := input.a with input.a as 1; x == 2; m := \"x\" }\n")}}

	lazyInputEnabled.Store(false)
	mode, reason := lazyStepMode(plain, true)
	require.Equal(t, "strict", mode)
	require.Equal(t, "switch off", reason)

	lazyInputEnabled.Store(true)
	mode, _ = lazyStepMode(plain, true)
	require.Equal(t, "lazy", mode)
	mode, reason = lazyStepMode(with, true)
	require.Equal(t, "strict", mode)
	require.Contains(t, reason, "with input")
	_, reason = lazyStepMode(plain, false)
	require.Contains(t, reason, "no cross-step context")
}
