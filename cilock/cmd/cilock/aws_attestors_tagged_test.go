// jade:ring local

//go:build aws_attestors

package main

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/cilock/cli"
)

// TestAWSAttestorsTagRegistersEveryGatedName holds cli's table of
// build-tagged attestors to what the AWS plugins register: with the tag,
// every name and type the default build refuses resolves, and each AWS
// attestor the tag links is in the table.
func TestAWSAttestorsTagRegistersEveryGatedName(t *testing.T) {
	gated := cli.BuildTaggedAttestors()
	for name, tag := range gated {
		if tag != cli.AWSAttestorsTag {
			continue
		}
		_, byName := attestation.FactoryByName(name)
		_, byType := attestation.FactoryByType(name)
		if !byName && !byType {
			t.Errorf("%s is gated behind %s but does not register with it", name, tag)
		}
	}
	for _, name := range []string{"aws", "aws-codebuild", "aws-config"} {
		f, ok := attestation.FactoryByName(name)
		if !ok {
			t.Fatalf("%s does not register with -tags %s", name, cli.AWSAttestorsTag)
		}
		if gated[name] != cli.AWSAttestorsTag {
			t.Errorf("%s registers under -tags %s but is not in cli's build-tagged table", name, cli.AWSAttestorsTag)
		}
		if typ := f().Type(); gated[typ] != cli.AWSAttestorsTag {
			t.Errorf("%s's type %s is not in cli's build-tagged table", name, typ)
		}
	}
}
