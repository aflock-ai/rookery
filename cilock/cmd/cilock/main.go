//go:debug fips140=on

// CIlock is a witness-compatible CI attestation CLI with all attestors and signers.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/cilock/cli"
	"github.com/aflock-ai/rookery/cilock/internal/loopbackhttp"

	// cilock-native attestor: binds attestations to the TestifySec platform
	// tenant/product when logged in (no-op otherwise).
	_ "github.com/aflock-ai/rookery/cilock/internal/attestors/platform"

	// Attestor plugins. The AWS attestors are in aws_attestors.go, behind
	// -tags aws_attestors.
	_ "github.com/aflock-ai/rookery/plugins/attestors/agent-session"
	_ "github.com/aflock-ai/rookery/plugins/attestors/alps-evidence"
	_ "github.com/aflock-ai/rookery/plugins/attestors/asff"
	_ "github.com/aflock-ai/rookery/plugins/attestors/base-ancestry"
	_ "github.com/aflock-ai/rookery/plugins/attestors/buildpacks"
	_ "github.com/aflock-ai/rookery/plugins/attestors/change-approval"
	_ "github.com/aflock-ai/rookery/plugins/attestors/code-review"
	_ "github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	_ "github.com/aflock-ai/rookery/plugins/attestors/compliance-evidence"
	_ "github.com/aflock-ai/rookery/plugins/attestors/configuration"
	_ "github.com/aflock-ai/rookery/plugins/attestors/content-facts"
	_ "github.com/aflock-ai/rookery/plugins/attestors/credential-use"
	_ "github.com/aflock-ai/rookery/plugins/attestors/dagger"
	_ "github.com/aflock-ai/rookery/plugins/attestors/data-inventory"
	_ "github.com/aflock-ai/rookery/plugins/attestors/design-signoff"
	_ "github.com/aflock-ai/rookery/plugins/attestors/docker"
	_ "github.com/aflock-ai/rookery/plugins/attestors/docker-bench"
	_ "github.com/aflock-ai/rookery/plugins/attestors/editor-extensions"
	_ "github.com/aflock-ai/rookery/plugins/attestors/environment"
	_ "github.com/aflock-ai/rookery/plugins/attestors/falco"
	_ "github.com/aflock-ai/rookery/plugins/attestors/fleet-change"
	_ "github.com/aflock-ai/rookery/plugins/attestors/gcp-iit"
	_ "github.com/aflock-ai/rookery/plugins/attestors/git"
	_ "github.com/aflock-ai/rookery/plugins/attestors/github"
	_ "github.com/aflock-ai/rookery/plugins/attestors/github-review"
	_ "github.com/aflock-ai/rookery/plugins/attestors/githubaction"
	_ "github.com/aflock-ai/rookery/plugins/attestors/githubwebhook"
	_ "github.com/aflock-ai/rookery/plugins/attestors/gitlab"
	_ "github.com/aflock-ai/rookery/plugins/attestors/gitlab-review"
	_ "github.com/aflock-ai/rookery/plugins/attestors/go-build"
	_ "github.com/aflock-ai/rookery/plugins/attestors/govulncheck"
	_ "github.com/aflock-ai/rookery/plugins/attestors/haskell-build"
	_ "github.com/aflock-ai/rookery/plugins/attestors/inclusion-proof"
	_ "github.com/aflock-ai/rookery/plugins/attestors/inspec"
	_ "github.com/aflock-ai/rookery/plugins/attestors/instruction-file"
	_ "github.com/aflock-ai/rookery/plugins/attestors/jenkins"
	_ "github.com/aflock-ai/rookery/plugins/attestors/jwt"
	_ "github.com/aflock-ai/rookery/plugins/attestors/k8smanifest"
	_ "github.com/aflock-ai/rookery/plugins/attestors/kube-bench"
	_ "github.com/aflock-ai/rookery/plugins/attestors/link"
	_ "github.com/aflock-ai/rookery/plugins/attestors/linkerd-check"
	_ "github.com/aflock-ai/rookery/plugins/attestors/lockfiles"
	_ "github.com/aflock-ai/rookery/plugins/attestors/material"
	_ "github.com/aflock-ai/rookery/plugins/attestors/maven"
	_ "github.com/aflock-ai/rookery/plugins/attestors/network-flows"
	_ "github.com/aflock-ai/rookery/plugins/attestors/nix"
	_ "github.com/aflock-ai/rookery/plugins/attestors/oci"
	_ "github.com/aflock-ai/rookery/plugins/attestors/omnitrail"
	_ "github.com/aflock-ai/rookery/plugins/attestors/oscap"
	_ "github.com/aflock-ai/rookery/plugins/attestors/pip-install"
	_ "github.com/aflock-ai/rookery/plugins/attestors/policyverify"
	_ "github.com/aflock-ai/rookery/plugins/attestors/product"
	_ "github.com/aflock-ai/rookery/plugins/attestors/prowler"
	_ "github.com/aflock-ai/rookery/plugins/attestors/sarif"
	_ "github.com/aflock-ai/rookery/plugins/attestors/sbom"
	_ "github.com/aflock-ai/rookery/plugins/attestors/scubagoggles"
	_ "github.com/aflock-ai/rookery/plugins/attestors/secretscan"
	_ "github.com/aflock-ai/rookery/plugins/attestors/semgrep"
	_ "github.com/aflock-ai/rookery/plugins/attestors/slsa"
	_ "github.com/aflock-ai/rookery/plugins/attestors/steampipe"
	_ "github.com/aflock-ai/rookery/plugins/attestors/structured-data"
	_ "github.com/aflock-ai/rookery/plugins/attestors/system-packages"
	_ "github.com/aflock-ai/rookery/plugins/attestors/test-results"
	_ "github.com/aflock-ai/rookery/plugins/attestors/trivy"
	_ "github.com/aflock-ai/rookery/plugins/attestors/vex"

	// Default signer plugins (lightweight set).
	// KMS, Vault, and SPIFFE signers are opt-in via rookery-builder
	// using `presets/all` (or by selecting individual signer modules).
	// See docs/signers.md for details.
	_ "github.com/aflock-ai/rookery/plugins/signers/file"
	_ "github.com/aflock-ai/rookery/plugins/signers/fulcio"

	// piv is the pure-Go (CGO_ENABLED=0) YubiKey PIV slot-9c signer. It drives
	// the smart card over PC/SC via goscard/purego (no cgo), so it ships in the
	// default static binary; it only touches hardware when --signer-piv-* is
	// actually selected for signing.
	_ "github.com/aflock-ai/rookery/plugins/signers/piv"
)

func main() {
	// Before anything reads a path or the environment: a cilock exec'd from
	// file capabilities keeps none unless this is a traced run
	// (docs/design/planned/cilock-file-capabilities.md).
	if err := cli.EnforceFileCaps(os.Args); err != nil {
		fmt.Fprintln(os.Stderr, "cilock:", err)
		os.Exit(cli.FileCapExitCode(err))
	}
	if err := loopbackhttp.Install(); err != nil {
		fmt.Fprintln(os.Stderr, "cilock HTTP transport:", err)
		os.Exit(1)
	}
	// Git executes gpg.x509.program directly and cannot include a subcommand in
	// that configuration value. Dispatch the narrow signing protocol before
	// Cobra, update checks, logging, or telemetry can write to its streams.
	if cli.IsGitSignerInvocation(os.Args[1:]) || cli.IsGitVerifyInvocation(os.Args[1:]) {
		if err := cli.RunGitProtocol(context.Background(), os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
			fmt.Fprintln(os.Stderr, "cilock git protocol:", err)
			os.Exit(1)
		}
		return
	}
	// `cilock -d` is the signing service. The exact first token selects it,
	// before Cobra, so `cilock run -d <dir>` keeps meaning --workingdir and the
	// serve role never runs the CLI's update check or telemetry
	// (docs/design/cilockd/cilock-d.md §3.2).
	if cli.IsDaemonInvocation(os.Args[1:]) {
		os.Exit(cli.RunDaemon(context.Background(), os.Args[2:], os.Stderr))
	}

	// Register legacy witness.dev type aliases so cilock can consume
	// attestations produced by witness (and vice versa).
	attestation.RegisterLegacyAliases()
	cli.Execute()
}
