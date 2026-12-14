// jade:ring local

package evidenceseal

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestParseDeliveryRoundTrip: what the server encodes is what a verifier
// reads, byte for byte in every field.
func TestParseDeliveryRoundTrip(t *testing.T) {
	s, _ := newCountersigner(t)
	env := []byte(`{"payloadType":"x","payload":"","signatures":[]}`)
	rec, err := Countersign(context.Background(), s, env, time.Date(2026, 11, 1, 0, 0, 0, 1, time.UTC), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range [][]Countersignature{{}, {rec}, {rec, rec}} {
		b, err := json.Marshal(Delivery{Countersignatures: want})
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseDelivery(b)
		if err != nil {
			t.Fatalf("%s: %v", b, err)
		}
		if len(got.Countersignatures) != len(want) {
			t.Fatalf("got %d records, want %d", len(got.Countersignatures), len(want))
		}
		for i := range want {
			g, w := got.Countersignatures[i], want[i]
			if g.Statement != w.Statement || string(g.Signature) != string(w.Signature) || string(g.PublicKey) != string(w.PublicKey) {
				t.Fatalf("record %d changed in transit", i)
			}
		}
	}
}

// TestParseDeliveryRefusesWhatDoesNotSayNone: only a present, empty list
// says "no records". A body that is not exactly the Delivery shape is
// refused, so a proxy's error page, a truncated body or a null list is never
// read as absent.
func TestParseDeliveryRefusesWhatDoesNotSayNone(t *testing.T) {
	empty, err := ParseDelivery([]byte(`{"countersignatures":[]}`))
	if err != nil || empty.Countersignatures == nil || len(empty.Countersignatures) != 0 {
		t.Fatalf("an empty list must parse as a non-nil empty list: %v %v", empty, err)
	}
	for name, body := range map[string]string{
		"empty body":       ``,
		"empty object":     `{}`,
		"null list":        `{"countersignatures":null}`,
		"null body":        `null`,
		"list not object":  `[]`,
		"string list":      `{"countersignatures":"[]"}`,
		"unknown field":    `{"countersignatures":[],"verified":true}`,
		"misspelt key":     `{"countersignature":[]}`,
		"two objects":      `{"countersignatures":[]}{"countersignatures":[]}`,
		"trailing garbage": `{"countersignatures":[]} x`,
		"truncated":        `{"countersignatures":[`,
		"null record":      `{"countersignatures":[null]}`,
		"record extra":     `{"countersignatures":[{"statement":"s","signature":"","public_key":"","verdict":"ok"}]}`,
		"html":             `<html>502 Bad Gateway</html>`,
		// encoding/json takes a case-folded key and the last of two; a strict
		// reader takes neither (#25757).
		"key twice":            `{"countersignatures":[],"countersignatures":[]}`,
		"key twice, records":   `{"countersignatures":[],"countersignatures":[{"statement":"s","signature":"","public_key":""}]}`,
		"key case-folded":      `{"Countersignatures":[]}`,
		"key upper":            `{"COUNTERSIGNATURES":[]}`,
		"key exact and folded": `{"countersignatures":[],"Countersignatures":[]}`,
		"record key folded":    `{"countersignatures":[{"Statement":"s","signature":"","public_key":""}]}`,
		"record key twice":     `{"countersignatures":[{"statement":"s","statement":"t","signature":"","public_key":""}]}`,
		"record field missing": `{"countersignatures":[{"statement":"s","signature":""}]}`,
		"record field null":    `{"countersignatures":[{"statement":null,"signature":"","public_key":""}]}`,
		"record not an object": `{"countersignatures":["s"]}`,
		"truncated mid-record": `{"countersignatures":[{"statement":"s","signature":"`,
		"truncated after list": `{"countersignatures":[]`,
	} {
		if d, err := ParseDelivery([]byte(body)); err == nil {
			t.Errorf("%s: %q parsed as %+v, want a refusal", name, body, d)
		}
	}
}

// TestDeliveryPath: the server mounts and cilock requests one path.
func TestDeliveryPath(t *testing.T) {
	if !strings.HasPrefix(DeliveryPath, "/v1/") || !strings.HasSuffix(DeliveryPath, "/") {
		t.Fatalf("DeliveryPath %q", DeliveryPath)
	}
}
