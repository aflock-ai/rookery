// Copyright 2024 The Witness Contributors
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

package environment

import (
	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/redact"
)

// obfuscatedValue is what a value whose key matches the sensitive list
// becomes. It is the URL-credential marker too, so a reader has one token to
// look for.
const obfuscatedValue = redact.Marker

// ObfuscateEnvironmentArray expects an array of strings representing environment variables.  Each element of the array is expected to be in the format of "KEY=VALUE".
// obfuscateList is the list of elements to obfuscate from variables, and for each element of variables that does not appear in the obfuscateList onAllowed will be called.
func ObfuscateEnvironmentArray(variables []string, obfuscateList map[string]struct{}, excludeKeys map[string]struct{}, onAllowed func(key, val, orig string)) {
	// One matcher for the list, shared with the command-run attestor: exact
	// entries match case-insensitively (R3-124), globs match the upper-cased
	// key, excluded keys are never obfuscated.
	matcher := attestation.NewSensitiveEnvMatcher(obfuscateList, excludeKeys)
	names := attestation.NewSecretNames(obfuscateList, excludeKeys)

	for _, v := range variables {
		key, val := splitVariable(v)

		if matcher.Match(key) {
			val = obfuscatedValue
		}

		// Outside the exclude check on purpose: see redactValue.
		onAllowed(key, redactValue(val, names), v)
	}
}

// redactValue removes the credentials a value carries by its SHAPE, whatever
// its key: the userinfo of a URL (redact.URLCredentials) and the value of a
// query parameter named for a credential, as a presigned URL's signature is
// (redact.URLQueryCredentials). It runs for every key, in every capture mode,
// whether or not the key list is enabled or the key is allowed by name:
// allowing a key corrects a false positive of the name heuristic, and these
// rules have no name to be wrong about.
//
// It also masks a secret INSIDE a value whose name says nothing, the way a
// command line carries one: MAVEN_OPTS="-Dhttp.proxyPassword=x", the same
// "-Dkey=value" and "--password x" reading the command-run attestor applies to
// argv (redact.SecretKeyedWords), and the token of an Authorization header or a
// JWT (redact.CredentialShapes).
func redactValue(val string, names *attestation.SecretNames) string {
	val = redact.URLQueryCredentials(redact.URLCredentials(val))
	val = redact.SecretKeyedWords(val, names.IsSecretKeyName)
	return redact.CredentialShapes(val)
}
