// jade:ring local
//
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package piv

import (
	"errors"
	"fmt"
	"testing"
)

// cardAnswering returns a transmit seam whose card answers every APDU with the
// given status word, counting the commands it saw.
func cardAnswering(sw1, sw2 byte, calls *int) func([]byte) (bool, []byte, error) {
	return func([]byte) (bool, []byte, error) {
		*calls++
		return parseTransmitResponse([]byte{sw1, sw2})
	}
}

// A card that refuses Yubico's GET VERSION as an unsupported instruction is a
// PIV card from another vendor (a CAC, say): it opens with no version. Any
// other refusal, or a transport failure, still fails the open.
func TestProbeYubiKeyVersion(t *testing.T) {
	for _, tc := range []struct {
		name      string
		sw1, sw2  byte
		wantErr   bool
		wantYubi  bool
		transport bool
	}{
		{name: "yubikey answers", sw1: 0x90, sw2: 0x00, wantYubi: true},
		{name: "INS not supported (6D00)", sw1: 0x6d, sw2: 0x00},
		{name: "CLA not supported (6E00)", sw1: 0x6e, sw2: 0x00},
		{name: "function not supported (6A81)", sw1: 0x6a, sw2: 0x81},
		{name: "security status (6982) is not an answer", sw1: 0x69, sw2: 0x82, wantErr: true},
		{name: "transport failure is not an answer", transport: true, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			fn := cardAnswering(tc.sw1, tc.sw2, &calls)
			if tc.sw1 == 0x90 {
				fn = func([]byte) (bool, []byte, error) { calls++; return false, []byte{5, 4, 3}, nil }
			}
			if tc.transport {
				fn = func([]byte) (bool, []byte, error) { calls++; return false, nil, errors.New("reader unplugged") }
			}
			v, err := ykProbeVersion(&scTx{transmitFn: fn})
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got := v != nil; !tc.wantErr && got != tc.wantYubi {
				t.Fatalf("yubikey = %v, want %v", got, tc.wantYubi)
			}
			if calls != 1 {
				t.Fatalf("calls = %d, want 1", calls)
			}
		})
	}
}

// Only an empty reader or a card without the PIV applet is a confirmed miss;
// a reader held by another process is not, so it can never be skipped.
func TestNoPIVCard(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"no card in reader", fmt.Errorf("connecting to smart card: %w", &scErr{rc: 0x8010000C}), true},
		{"card removed", fmt.Errorf("connecting to smart card: %w", &scErr{rc: 0x80100069}), true},
		{"no piv applet", fmt.Errorf("opening: %w", &selectErr{err: fmt.Errorf("command failed: %w", &apduErr{0x6a, 0x82})}), true},
		{"6A82 after SELECT is not a miss", fmt.Errorf("getting yubikey version: %w", &apduErr{0x6a, 0x82}), false},
		{"sharing violation", fmt.Errorf("connecting to smart card: %w", &scErr{rc: 0x8010000B}), false},
		{"card not responding", &scErr{rc: 0x80100066}, false},
		{"other apdu refusal", &apduErr{0x69, 0x82}, false},
		{"plain error", errors.New("pcsc daemon down"), false},
	} {
		if got := NoPIVCard(tc.err); got != tc.want {
			t.Errorf("%s: NoPIVCard = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// Yubico-only operations on a card that is not a YubiKey refuse with
// ErrNotYubiKey before any APDU reaches the card, so an attestation can never
// be read off a non-Yubico card's vendor object and taken as Yubico's.
func TestYubicoOnlyOpsRefuseOnOtherCards(t *testing.T) {
	calls := 0
	yk := &YubiKey{tx: &scTx{transmitFn: cardAnswering(0x90, 0x00, &calls)}}
	if yk.IsYubiKey() {
		t.Fatal("a card with no version reported itself a YubiKey")
	}
	if _, err := yk.Serial(); !errors.Is(err, ErrNotYubiKey) {
		t.Fatalf("Serial err = %v, want ErrNotYubiKey", err)
	}
	if _, err := yk.Attest(SlotSignature); !errors.Is(err, ErrNotYubiKey) {
		t.Fatalf("Attest err = %v, want ErrNotYubiKey", err)
	}
	if _, err := yk.AttestationCertificate(); !errors.Is(err, ErrNotYubiKey) {
		t.Fatalf("AttestationCertificate err = %v, want ErrNotYubiKey", err)
	}
	if got := yk.Version(); got != (Version{}) {
		t.Fatalf("Version = %+v, want zero", got)
	}
	if supportsVersion(nil, 0, 0, 0) {
		t.Fatal("supportsVersion(nil) = true")
	}
	if calls != 0 {
		t.Fatalf("%d APDUs reached a non-YubiKey card", calls)
	}
}
