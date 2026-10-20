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

package cli

import "fmt"

// AWSAttestorsTag is the build tag that links the AWS attestors into
// cmd/cilock (cmd/cilock/aws_attestors.go). They carry the AWS SDK, which no
// other attestor needs, so the default build, the release binaries included,
// leaves them out.
const AWSAttestorsTag = "aws_attestors"

// buildTaggedAttestors maps every name and predicate type an attestor left out
// of the default build answers to, to the tag that links it. A request for
// one that this binary did not register is refused with the tag to build
// with, rather than as an unknown attestor. The aws_attestors-tagged test in
// cmd/cilock holds these entries to what the plugins register.
var buildTaggedAttestors = map[string]string{
	"aws":           AWSAttestorsTag, // aws-iid: EC2 instance identity
	"aws-codebuild": AWSAttestorsTag,
	"aws-config":    AWSAttestorsTag,
	"https://aflock.ai/attestations/aws/v0.1":           AWSAttestorsTag,
	"https://aflock.ai/attestations/aws-codebuild/v0.1": AWSAttestorsTag,
	"https://aflock.ai/attestations/aws-config/v0.1":    AWSAttestorsTag,
}

// BuildTaggedAttestors returns a copy of buildTaggedAttestors.
func BuildTaggedAttestors() map[string]string {
	out := make(map[string]string, len(buildTaggedAttestors))
	for k, v := range buildTaggedAttestors {
		out[k] = v
	}
	return out
}

// attestorNotInBuild reports the refusal for an attestor this build leaves
// out behind a build tag, or "" when name is not one.
func attestorNotInBuild(name string) string {
	tag, ok := buildTaggedAttestors[name]
	if !ok || isRegisteredAttestor(name) {
		return ""
	}
	return fmt.Sprintf("%q is not in this build of cilock; build cilock with -tags %s (go build -tags %s ./cmd/cilock)", name, tag, tag)
}
