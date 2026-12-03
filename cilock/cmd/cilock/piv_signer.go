//go:build !no_piv_signer

package main

// piv is the YubiKey PIV slot-9c signer. It needs no cgo, but it drives the
// smart card over PC/SC via goscard and purego, and purego's fakecgo imports
// libc dynamically, so a cilock that links it is a dynamically linked
// executable (PT_INTERP /lib64/ld-linux-x86-64.so.2, NEEDED libc.so.6) even
// with CGO_ENABLED=0. The default build keeps it; it only touches hardware when
// --signer-piv-* is selected. -tags no_piv_signer leaves it out and gives a
// static binary: the appliance's offline verifier builds that way, because it
// must exec on a musl or minimal host and never signs (#24902).
import _ "github.com/aflock-ai/rookery/plugins/signers/piv"
