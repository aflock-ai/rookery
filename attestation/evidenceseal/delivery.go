package evidenceseal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// ParseDelivery reads a Delivery strictly: one JSON object, no unknown
// field, and the list present. A missing or null list is refused, so only a
// body that says "no records" reads as an empty list.
func ParseDelivery(b []byte) (Delivery, error) {
	var raw struct {
		Countersignatures *[]*Countersignature `json:"countersignatures"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return Delivery{}, fmt.Errorf("countersignature delivery: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Delivery{}, errors.New("countersignature delivery: data after the object")
	}
	if raw.Countersignatures == nil {
		return Delivery{}, errors.New("countersignature delivery: no countersignatures list")
	}
	d := Delivery{Countersignatures: make([]Countersignature, 0, len(*raw.Countersignatures))}
	for i, rec := range *raw.Countersignatures {
		if rec == nil {
			return Delivery{}, fmt.Errorf("countersignature delivery: record %d is null", i)
		}
		d.Countersignatures = append(d.Countersignatures, *rec)
	}
	return d, nil
}
