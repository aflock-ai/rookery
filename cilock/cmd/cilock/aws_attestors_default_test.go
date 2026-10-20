// jade:ring local

//go:build !aws_attestors

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/cilock/cli"
)

// TestDefaultBuildLeavesOutTheAWSAttestors: package main links what the
// release links, so none of the AWS attestors registers here, and `cilock
// run -a <one>` refuses with the build tag, not as an unknown attestor.
func TestDefaultBuildLeavesOutTheAWSAttestors(t *testing.T) {
	gated := cli.BuildTaggedAttestors()
	if len(gated) == 0 {
		t.Fatal("no build-tagged attestors declared")
	}
	for name, tag := range gated {
		if tag != cli.AWSAttestorsTag {
			continue
		}
		if _, ok := attestation.FactoryByName(name); ok {
			t.Errorf("%s registers by name in the default build", name)
		}
		if _, ok := attestation.FactoryByType(name); ok {
			t.Errorf("%s registers by type in the default build", name)
		}
	}

	key := writeTestKey(t)
	for _, name := range []string{"aws", "aws-codebuild", "aws-config", "https://aflock.ai/attestations/aws/v0.1"} {
		t.Run(name, func(t *testing.T) {
			root := cli.New()
			var out bytes.Buffer
			root.SetOut(&out)
			root.SetErr(&out)
			root.SetArgs([]string{"run", "--offline", "-k", key, "--step", "s", "-a", name,
				"-o", filepath.Join(t.TempDir(), "out.json"), "--", "true"})
			err := root.Execute()
			if err == nil {
				t.Fatalf("cilock run -a %s succeeded in the default build", name)
			}
			want := "not in this build of cilock; build cilock with -tags " + cli.AWSAttestorsTag
			if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), name) {
				t.Errorf("error %q\ndoes not name %q and say %q", err, name, want)
			}
		})
	}
}

func writeTestKey(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestDefaultBuildLinksNoAWSSDK holds the point of the tag: the default
// cilock links no AWS SDK package. slsa, which records a CodeBuild build ARN,
// reads it through an interface for exactly this reason.
func TestDefaultBuildLinksNoAWSSDK(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH")
	}
	cmd := exec.Command(goBin, "list", "-deps", ".")
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list -deps: %v", err)
	}
	var bad []string
	for _, pkg := range strings.Fields(string(out)) {
		if strings.HasPrefix(pkg, "github.com/aws/aws-sdk-go-v2") ||
			strings.HasPrefix(pkg, "github.com/aflock-ai/rookery/plugins/attestors/aws-") {
			bad = append(bad, pkg)
		}
	}
	if len(bad) > 0 {
		t.Errorf("the default cilock links %d AWS package(s):\n  %s", len(bad), strings.Join(bad, "\n  "))
	}
}
