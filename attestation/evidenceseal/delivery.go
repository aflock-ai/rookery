package evidenceseal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
)

// DeliveryPath is the Archivista read, under the same base as
// /v1/download/{gitoid}, that returns the countersign records stored for one
// envelope: DeliveryPath + gitoid
// (docs/design/planned/evidence-countersignature.md, "Delivery").
const DeliveryPath = "/v1/countersignatures/"

// Delivery is the body of a DeliveryPath read. The records are as stored and
// unverified: a verifier checks each against the envelope bytes it holds
// (VerifyCountersignature) and drops what fails.
type Delivery struct {
	Countersignatures []Countersignature `json:"countersignatures"`
}

// ParseDelivery reads a Delivery strictly: one JSON object whose only key is
// "countersignatures", spelt exactly and given once, holding a list of
// records with exactly the keys "statement", "signature" and "public_key".
// encoding/json alone would take a case-folded key and the last of two
// duplicates; this takes neither. A missing or null list is refused, so only
// a body that says "no records" reads as an empty list.
func ParseDelivery(b []byte) (Delivery, error) {
	top, err := exactObject(b, "countersignatures")
	if err != nil {
		return Delivery{}, fmt.Errorf("countersignature delivery: %w", err)
	}
	var list []json.RawMessage
	if err := json.Unmarshal(top["countersignatures"], &list); err != nil || list == nil {
		return Delivery{}, errors.New("countersignature delivery: countersignatures is not a list")
	}
	d := Delivery{Countersignatures: make([]Countersignature, 0, len(list))}
	for i, raw := range list {
		rec, err := parseRecord(raw)
		if err != nil {
			return Delivery{}, fmt.Errorf("countersignature delivery: record %d: %w", i, err)
		}
		d.Countersignatures = append(d.Countersignatures, rec)
	}
	return d, nil
}

// parseRecord reads one record with exactly its three keys, none null.
func parseRecord(raw []byte) (Countersignature, error) {
	var rec Countersignature
	f, err := exactObject(raw, "statement", "signature", "public_key")
	if err != nil {
		return rec, err
	}
	for _, field := range []struct {
		name string
		dst  any
	}{{"statement", &rec.Statement}, {"signature", &rec.Signature}, {"public_key", &rec.PublicKey}} {
		v := f[field.name]
		if bytes.Equal(v, []byte("null")) {
			return rec, fmt.Errorf("%s is null", field.name)
		}
		if err := json.Unmarshal(v, field.dst); err != nil {
			return rec, fmt.Errorf("%s: %w", field.name, err)
		}
	}
	return rec, nil
}

// exactObject reads b as exactly one JSON object whose keys are names, each
// spelt exactly and present once, and returns each value's raw bytes.
func exactObject(b []byte, names ...string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not a JSON object")
	}
	out := make(map[string]json.RawMessage, len(names))
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, _ := tok.(string)
		if !slices.Contains(names, key) {
			return nil, fmt.Errorf("unknown field %q", key)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("field %q given twice", key)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		out[key] = v
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errors.New("object not closed")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("data after the object")
	}
	for _, n := range names {
		if _, ok := out[n]; !ok {
			return nil, fmt.Errorf("no %q field", n)
		}
	}
	return out, nil
}
