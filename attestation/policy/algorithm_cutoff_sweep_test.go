// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package policy

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/evidenceseal"
	"github.com/stretchr/testify/require"
)

var verifierType = reflect.TypeOf((*cryptoutil.Verifier)(nil)).Elem()

// sweepForKeyIDs walks every field of v (maps, slices, structs, pointers,
// interfaces) and returns a path for every place a refused key id survives:
// a map key, a string value, or a verifier whose key id it is.
func sweepForKeyIDs(v reflect.Value, path string, refused map[string]bool, depth int, hits *[]string) {
	if depth > 16 || !v.IsValid() {
		return
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		sweepReference(v, path, refused, depth, hits)
	case reflect.String:
		if refused[v.String()] {
			*hits = append(*hits, path)
		}
	case reflect.Map:
		iter := v.MapRange()
		for iter.Next() {
			k := iter.Key()
			if k.Kind() == reflect.String && refused[k.String()] {
				*hits = append(*hits, fmt.Sprintf("%s[%q] (map key)", path, k.String()))
			}
			sweepForKeyIDs(iter.Value(), fmt.Sprintf("%s[%v]", path, k), refused, depth+1, hits)
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			sweepForKeyIDs(v.Index(i), fmt.Sprintf("%s[%d]", path, i), refused, depth+1, hits)
		}
	case reflect.Struct:
		if v.Type() == reflect.TypeOf(time.Time{}) {
			return
		}
		for i := 0; i < v.NumField(); i++ {
			sweepForKeyIDs(v.Field(i), path+"."+v.Type().Field(i).Name, refused, depth+1, hits)
		}
	}
}

// sweepReference checks a verifier by its key id and walks any other
// pointer or interface into what it holds.
func sweepReference(v reflect.Value, path string, refused map[string]bool, depth int, hits *[]string) {
	if v.IsNil() {
		return
	}
	if !v.Type().Implements(verifierType) {
		sweepForKeyIDs(v.Elem(), path, refused, depth+1, hits)
		return
	}
	if kid, err := v.Interface().(cryptoutil.Verifier).KeyID(); err == nil && refused[kid] {
		*hits = append(*hits, path+" (verifier)")
	}
}

// Every per-signer field of a triaged collection is derived from the admitted
// signatures: after the cutoff refuses one, no field of the result (walked by
// reflection, so a field added later is swept too) still names its key id:
// not Verifiers, ValidFunctionaries, VerifiedTimestampsByKeyID, nor the
// envelope's signatures. A retired signature's timestamp must not vouch for a
// live one. Both a refusal on records that were read and one on a read that
// failed are swept.
func TestAlgorithmCutoffLeavesNoTraceOfARefusedSigner(t *testing.T) {
	f := newCutoffFixture(t)
	now := f.cutoff.Add(time.Hour)
	fresh := now.Add(-time.Minute)
	for name, records := range map[string]CountersignRecords{
		"no record": func(context.Context, string) ([]evidenceseal.Countersignature, error) {
			return []evidenceseal.Countersignature{}, nil
		},
		"read failed": func(context.Context, string) ([]evidenceseal.Countersignature, error) {
			return nil, errors.New("archivista countersignatures: 503")
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := f.collection(f.stored, f.live, f.retired)
			c.ValidFunctionaries = nil
			c.VerifiedTimestampsByKeyID = map[string][]time.Time{f.liveID: {fresh}, f.retiredID: {fresh}}
			c.Envelope.Signatures = []dsse.Signature{{KeyID: f.liveID}, {KeyID: f.retiredID}}
			shared := c.VerifiedTimestampsByKeyID
			step := Step{Name: "build", Functionaries: []Functionary{{Type: "publickey", PublicKeyID: f.retiredID}, {Type: "publickey", PublicKeyID: f.liveID}}}
			kept, rejected := step.triageOne(context.Background(), f.newCutoff(now, []string{f.pin}, records), c, nil)
			require.Nil(t, rejected, "the live signer carries the collection")
			var hits []string
			sweepForKeyIDs(reflect.ValueOf(kept), "result", map[string]bool{f.retiredID: true}, 0, &hits)
			require.Empty(t, hits, "fields still naming the refused signer")
			require.Equal(t, []time.Time{fresh}, kept.VerifiedTimestampsByKeyID[f.liveID], "the admitted signer keeps its own times")
			require.Contains(t, shared, f.retiredID, "the source's map is copied, never edited")
		})
	}
}
