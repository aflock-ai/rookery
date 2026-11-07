// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package trfuzz

import (
	"encoding/json"
	"errors"
)

// Record is the JSON the harness writes over the side channel after running a
// program: the ground truth plus the effective op list (each op as it actually
// ran). The judge step reads it back and diffs it against the tracer's
// attestation. Seed carries the whole reproducer: the same seed regenerates
// the same program, and EffectiveOps records any runtime fallback (an io_uring
// op that ran as an ordinary syscall) so the oracle judges what truly happened.
type Record struct {
	Seed         int64 `json:"seed"`
	Truth        Truth `json:"truth"`
	EffectiveOps []Op  `json:"effectiveOps"`
}

// MarshalRecord serializes a run record.
func MarshalRecord(seed int64, tr Truth, eff []Op) ([]byte, error) {
	return json.Marshal(Record{Seed: seed, Truth: tr, EffectiveOps: eff})
}

// UnmarshalRecord parses a run record and refuses one without its truth or
// its effective ops. `{}` or `null` would otherwise decode to an empty truth,
// and an empty truth judges as a clean run (Codex, #17538 r3).
func UnmarshalRecord(b []byte) (Record, error) {
	var raw struct {
		Truth        json.RawMessage `json:"truth"`
		EffectiveOps json.RawMessage `json:"effectiveOps"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return Record{}, err
	}
	if len(raw.Truth) == 0 || string(raw.Truth) == "null" {
		return Record{}, errors.New("trfuzz: run record has no truth")
	}
	var r Record
	if err := json.Unmarshal(b, &r); err != nil {
		return Record{}, err
	}
	if len(r.EffectiveOps) == 0 {
		return Record{}, errors.New("trfuzz: run record has no effective ops")
	}
	return r, nil
}

// Reproducer is a minimized finding ready to replay: the seed it came from,
// the minimal op list that still diverges, and the findings those ops produce.
type Reproducer struct {
	Seed     int64     `json:"seed"`
	Arm      string    `json:"arm"`
	Ops      []Op      `json:"ops"`
	Findings []Finding `json:"findings"`
}
