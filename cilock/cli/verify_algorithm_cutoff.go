// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation/algpolicy"
	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/evidenceseal"
	"github.com/aflock-ai/rookery/attestation/policy"
)

// algorithmCutoffFromFlags parses --algorithm-retire-after (<id>=<RFC 3339
// time>) and --countersign-key-sha256 into the cutoff the policy engine
// decides every step's signers under (policy.WithAlgorithmCutoff). No cutoff
// is nil: verify decides as it always has. Pins without a cutoff are refused,
// since they would do nothing, and so is every malformed value: an empty one
// from an unset CI variable must never turn the cutoff off.
func algorithmCutoffFromFlags(retireAfter, pins []string) (*policy.AlgorithmCutoff, error) {
	if len(retireAfter) == 0 {
		if len(pins) > 0 {
			return nil, errors.New("--countersign-key-sha256 needs --algorithm-retire-after: without a cutoff no record is read")
		}
		return nil, nil
	}
	c := &policy.AlgorithmCutoff{Policy: algpolicy.Policy{RetireAfter: map[string]time.Time{}}}
	for _, kv := range retireAfter {
		id, at, ok := strings.Cut(kv, "=")
		if !ok {
			return nil, fmt.Errorf("--algorithm-retire-after %q is not <algorithm id>=<RFC 3339 time>", kv)
		}
		if _, registered := cryptoutil.LookupAlgorithm(id); !registered {
			return nil, fmt.Errorf("--algorithm-retire-after: %q is not a registered algorithm id", id)
		}
		if _, dup := c.Policy.RetireAfter[id]; dup {
			return nil, fmt.Errorf("--algorithm-retire-after: %q given twice", id)
		}
		t, err := time.Parse(time.RFC3339, at)
		if err != nil {
			return nil, fmt.Errorf("--algorithm-retire-after %q: %w", kv, err)
		}
		c.Policy.RetireAfter[id] = t
	}
	for _, p := range pins {
		if len(p) != 64 || strings.Trim(p, "0123456789abcdef") != "" {
			return nil, fmt.Errorf("--countersign-key-sha256 %q is not 64 lowercase hex digits (the SHA-256 of the key's SubjectPublicKeyInfo DER)", p)
		}
		c.Pins = append(c.Pins, p)
	}
	return c, nil
}

// countersignRecordsFrom reads records from Archivista's delivery path
// (evidenceseal.DeliveryPath). Any status but 200 is an error, never "no
// record". Nil without a client: the engine then has no store to read.
func countersignRecordsFrom(client *archivista.Client) policy.CountersignRecords {
	if client == nil {
		return nil
	}
	return func(ctx context.Context, gitoid string) ([]evidenceseal.Countersignature, error) {
		d, err := client.Countersignatures(ctx, gitoid)
		if err != nil {
			return nil, err
		}
		return d.Countersignatures, nil
	}
}
