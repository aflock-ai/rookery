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
	"github.com/aflock-ai/rookery/attestation/assurance"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// signersContextKey carries an external's verified signers from
// verifyExternalAttestations to buildRegoInput, which lifts them to
// input.signers. Like the other reserved keys it is not a valid step name.
const signersContextKey = "__signers__"

// externalSignerContext is the Rego context for an external: nil (the bare
// predicate) unless the external sets SignerInput.
func externalSignerContext(ext ExternalAttestation, functionaries []cryptoutil.Verifier, steps map[string]StepResult) map[string]interface{} {
	if !ext.SignerInput {
		return nil
	}
	ctx := map[string]interface{}{signersContextKey: factList(functionaries)}
	if len(ext.SignersFrom) > 0 {
		ctx[stepSignersContextKey] = stepSignerFacts(ext.SignersFrom, steps)
	}
	return ctx
}

func factList(verifiers []cryptoutil.Verifier) []interface{} {
	facts := signerFacts(verifiers)
	list := make([]interface{}, 0, len(facts))
	for _, f := range facts {
		list = append(list, f)
	}
	return list
}

// signerFacts reads what a rule may know about each signer from the verifier
// itself: its key id, and for an X.509 leaf the email and URI SANs and the
// assurance level the platform Fulcio stamped (assurance.Level, the one strict
// reader). An unreadable, repeated or unknown level is "", never a default.
// The caller passes only functionary-matched verifiers.
func signerFacts(verifiers []cryptoutil.Verifier) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(verifiers))
	for _, v := range verifiers {
		if v == nil {
			continue
		}
		kid, _ := v.KeyID()
		fact := map[string]interface{}{
			"keyid": kid, "x509": false, "emails": []interface{}{}, "uris": []interface{}{}, "assurance": "",
		}
		if x, ok := v.(*cryptoutil.X509Verifier); ok {
			cert := x.Certificate()
			fact["x509"] = true
			emails := make([]interface{}, 0, len(cert.EmailAddresses))
			for _, e := range cert.EmailAddresses {
				emails = append(emails, e)
			}
			fact["emails"] = emails
			uris := make([]interface{}, 0, len(cert.URIs))
			for _, u := range cert.URIs {
				uris = append(uris, u.String())
			}
			fact["uris"] = uris
			if level, err := assurance.Level(cert.Extensions); err == nil {
				fact["assurance"] = level
			}
		}
		out = append(out, fact)
	}
	return out
}
