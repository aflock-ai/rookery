// Copyright 2026 The Rookery Contributors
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

package oci

import (
	"crypto"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/log"
)

// buildah push (#17183). Buildah prints no digest when it pushes; it writes
// the pushed manifest's digest to a file only when asked, with
// `buildah push --digestfile <file>`. So for a direct `buildah push` that
// exited 0, the digest is read from that file after the command, and the
// reference is the push destination from argv.
//
// As with the docker and crane grammars, precision wins over recall: argv is
// parsed against buildah push's own flag set, and anything it cannot place
// (an unknown flag, a repeated --digestfile, a non-registry transport, an
// unqualified destination) yields no subject and a warning naming why.

// buildahPushValueFlags take a value, as the next argument or after "=".
var buildahPushValueFlags = map[string]bool{
	"--authfile": true, "--cert-dir": true, "--creds": true, "--digestfile": true,
	"--format": true, "-f": true, "--retry": true, "--retry-delay": true,
	"--sign-by": true, "--signature-policy": true, "--compression-format": true,
	"--compression-level": true, "--encryption-key": true, "--encrypt-layer": true,
	"--sign-passphrase-file": true, "--sign-by-sigstore": true,
	"--sign-by-sigstore-private-key": true,
}

// buildahPushBoolFlags take no separate value ("--tls-verify=false" is one
// argument).
var buildahPushBoolFlags = map[string]bool{
	"--all": true, "--disable-compression": true, "-D": true, "--force-compression": true,
	"--quiet": true, "-q": true, "--remove-signatures": true, "--rm": true, "--tls-verify": true,
}

// nonRegistryTransports are containers/image transports that do not write to
// a registry: a push to one names no registry manifest.
var nonRegistryTransports = []string{
	"oci:", "oci-archive:", "dir:", "docker-archive:", "docker-daemon:", "containers-storage:", "sif:",
}

// digestFileRE is the whole of what buildah writes to --digestfile.
var digestFileRE = regexp.MustCompile(`^sha256:([0-9a-f]{64})\n?$`)

// maxDigestFileSize bounds the read: the file holds one digest.
const maxDigestFileSize = 128

func isBuildahPushCommand(cmd []string) bool {
	return len(cmd) >= 2 && strings.TrimSuffix(filepath.Base(cmd[0]), ".exe") == "buildah" && cmd[1] == "push"
}

// scanBuildahPushArgs splits the arguments after `buildah push` into
// positionals and every --digestfile value, or says which flag it cannot
// place.
func scanBuildahPushArgs(args []string) (positional, digestFiles []string, reason string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return append(positional, args[i+1:]...), digestFiles, ""
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positional = append(positional, arg)
			continue
		}
		name, value, inline := strings.Cut(arg, "=")
		if buildahPushBoolFlags[name] {
			continue
		}
		if !buildahPushValueFlags[name] {
			return nil, nil, "unrecognised flag " + name
		}
		if !inline {
			if i+1 >= len(args) {
				return nil, nil, "flag " + name + " has no value"
			}
			i++
			value = args[i]
		}
		if name == "--digestfile" {
			digestFiles = append(digestFiles, value)
		}
	}
	return positional, digestFiles, ""
}

// parseBuildahPush returns the --digestfile and the registry reference a
// `buildah push` argv names, or a reason it names no registry push.
func parseBuildahPush(cmd []string) (digestFile, reference, reason string) {
	positional, digestFiles, reason := scanBuildahPushArgs(cmd[2:])
	if reason != "" {
		return "", "", reason
	}
	if len(digestFiles) == 0 {
		return "", "", "no --digestfile: buildah prints no pushed digest, so pass --digestfile <file> to record it"
	}
	if len(digestFiles) > 1 || digestFiles[0] == "" {
		return "", "", "--digestfile given more than once or empty"
	}
	digestFile = digestFiles[0]
	if len(positional) != 1 && len(positional) != 2 {
		return "", "", fmt.Sprintf("want IMAGE [DESTINATION], got %d arguments", len(positional))
	}
	dest := positional[len(positional)-1]
	for _, t := range nonRegistryTransports {
		if strings.HasPrefix(dest, t) {
			return "", "", "destination " + dest + " is not a registry"
		}
	}
	dest = strings.TrimPrefix(dest, "docker://")
	if dest == "" || strings.ContainsAny(dest, " \t\r\n") || !hasExplicitRegistry(dest) {
		return "", "", "destination " + dest + " names no registry host: a short name resolves through registries.conf, which the record cannot claim"
	}
	return digestFile, dest, ""
}

// hasExplicitRegistry reports whether ref's first component is a registry
// host, by the rule the docker reference grammar uses: it contains a "." or a
// ":", or is "localhost". "acme/app:1" names a namespace, not a registry.
func hasExplicitRegistry(ref string) bool {
	host, rest, ok := strings.Cut(ref, "/")
	if !ok || host == "" || rest == "" {
		return false
	}
	return host == "localhost" || strings.ContainsAny(host, ".:")
}

// buildahPushDigest reads the digest a successful `buildah push` wrote to its
// --digestfile. When that file is also a product, its bytes must still hash
// to the product's recorded digest: a file changed after it was measured is
// refused, not read.
func buildahPushDigest(ctx *attestation.AttestationContext, cmd []string) (RegistryDigest, bool) {
	file, ref, reason := parseBuildahPush(cmd)
	if reason != "" {
		log.Warnf("(attestation/oci) buildah push recorded no registry digest: %s", reason)
		return RegistryDigest{}, false
	}
	path := ctx.ResolvePath(file)
	raw, err := readDigestFile(path)
	if err != nil {
		log.Warnf("(attestation/oci) buildah push recorded no registry digest: --digestfile %s: %v", file, err)
		return RegistryDigest{}, false
	}
	m := digestFileRE.FindSubmatch(raw)
	if m == nil {
		log.Warnf("(attestation/oci) buildah push recorded no registry digest: --digestfile %s does not hold one sha256 digest", file)
		return RegistryDigest{}, false
	}
	sha256Key := cryptoutil.DigestValue{Hash: crypto.SHA256}
	for key, product := range ctx.Products() {
		if ctx.ResolvePath(key) != path {
			continue
		}
		got, err := cryptoutil.CalculateDigestSetFromBytes(raw, []cryptoutil.DigestValue{sha256Key})
		if err != nil || got[sha256Key] != product.Digest[sha256Key] {
			log.Warnf("(attestation/oci) buildah push recorded no registry digest: --digestfile %s changed after the product attestor measured it", file)
			return RegistryDigest{}, false
		}
	}
	return newRegistryDigest(ref, string(m[1])), true
}

// readDigestFile reads one snapshot of a small regular file.
func readDigestFile(path string) ([]byte, error) {
	if info, err := os.Lstat(path); err != nil {
		return nil, err
	} else if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(path) //nolint:gosec // G304: the --digestfile the observed buildah push named
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxDigestFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxDigestFileSize {
		return nil, errors.New("larger than one digest")
	}
	return raw, nil
}
