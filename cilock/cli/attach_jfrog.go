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

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/cilock/internal/jfrogevd"
	"github.com/spf13/cobra"
)

// jfrogFlags are the jfrog-evidence options attach and jfrog-key share.
type jfrogFlags struct {
	url, alias string
	bundle     bool
	registries []string
}

func (f *jfrogFlags) register(cmd *cobra.Command, attach bool) {
	cmd.Flags().StringVar(&f.url, "jfrog-url", "", "JFrog Platform URL, e.g. https://acme.jfrog.io (default $JFROG_URL, then the jf CLI's default server)")
	if attach {
		cmd.Flags().StringVar(&f.alias, "jfrog-key-alias", "", "trusted-key alias to send as the keyid to JFrog Evidence (default: the envelope's own keyid)")
		cmd.Flags().BoolVar(&f.bundle, "jfrog-sigstore-bundle", false, "send JFrog Evidence a Sigstore bundle instead of the DSSE envelope (keeps the timestamp; JFrog does not key-verify it)")
		cmd.Flags().StringSliceVar(&f.registries, "jfrog-registry", nil, "docker registry host, besides the platform's own, that may receive the JFrog token when resolving the image (the subdomain method, e.g. acme-docker-local.jfrog.io); repeatable")
	}
}

// client pairs a platform with its own token: --jfrog-url or $JFROG_URL with
// $JFROG_ACCESS_TOKEN; else the jf CLI server at that URL; else, with no URL
// given, the jf CLI's default server. A stored token is never paired with
// another server's URL.
func (f *jfrogFlags) client() (jfrogevd.Client, error) {
	u, token := f.url, os.Getenv("JFROG_ACCESS_TOKEN")
	if u == "" {
		u = os.Getenv("JFROG_URL")
	}
	if u != "" && token != "" {
		return jfrogevd.Client{URL: u, Token: token, RegistryHosts: f.registries}, nil
	}
	ju, jt, err := jfConfigServer(u)
	if err != nil {
		return jfrogevd.Client{}, fmt.Errorf("no JFrog credentials: set JFROG_ACCESS_TOKEN (and --jfrog-url or JFROG_URL), or configure the jf CLI (%w)", err)
	}
	return jfrogevd.Client{URL: ju, Token: jt, RegistryHosts: f.registries}, nil
}

// origin is u's scheme and host, lower-cased and without the scheme's
// default port; empty when u has none.
func origin(u string) string {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil || p.Host == "" {
		return ""
	}
	s, h := strings.ToLower(p.Scheme), strings.ToLower(p.Host)
	switch s {
	case "https":
		h = strings.TrimSuffix(h, ":443")
	case "http":
		h = strings.TrimSuffix(h, ":80")
	}
	return s + "://" + h
}

// jfConfigServer reads a server from the jf CLI's config file: the one at
// want's origin, or with want empty the default one. It returns the URL to
// use and that server's own token.
func jfConfigServer(want string) (string, string, error) {
	home := os.Getenv("JFROG_CLI_HOME_DIR")
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return "", "", err
		}
		home = filepath.Join(h, ".jfrog")
	}
	path := filepath.Join(home, "jfrog-cli.conf.v6")
	b, err := os.ReadFile(path) //nolint:gosec // the jf CLI's own config
	if err != nil {
		return "", "", err
	}
	var conf struct {
		Servers []struct {
			URL         string `json:"url"`
			AccessToken string `json:"accessToken"`
			IsDefault   bool   `json:"isDefault"`
		} `json:"servers"`
	}
	if err := json.Unmarshal(b, &conf); err != nil {
		return "", "", fmt.Errorf("%s: %w (an encrypted jf config is not read)", path, err)
	}
	if want != "" {
		o := origin(want)
		for _, s := range conf.Servers {
			if o != "" && origin(s.URL) == o && s.AccessToken != "" {
				return want, s.AccessToken, nil
			}
		}
		return "", "", fmt.Errorf("%s: no server at %s, and a token stored for another server is not sent there", path, want)
	}
	for _, s := range conf.Servers {
		if s.IsDefault || len(conf.Servers) == 1 {
			if s.URL == "" || s.AccessToken == "" {
				return "", "", fmt.Errorf("%s: the default server has no url or access token", path)
			}
			return s.URL, s.AccessToken, nil
		}
	}
	return "", "", fmt.Errorf("%s: no default server", path)
}

// publicKeyOnly reads the first PEM block of raw, which must be a PUBLIC KEY,
// and returns the key and its PEM re-encoded from the parsed key alone. The
// file's own bytes are never uploaded, so a private key, in the block or
// anywhere after it, cannot reach JFrog.
func publicKeyOnly(raw []byte) (crypto.PublicKey, string, error) {
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, "", errors.New("not a PEM file")
	}
	if blk.Type != string(cryptoutil.PublicKeyPEMType) {
		return nil, "", fmt.Errorf("want a PEM PUBLIC KEY block, got %q; only a public key is uploaded", blk.Type)
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, "", err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, "", err
	}
	return pub, string(pem.EncodeToMemory(&pem.Block{Type: string(cryptoutil.PublicKeyPEMType), Bytes: der})), nil
}

// jfrogKeyCmd is `cilock attach jfrog-key`.
func jfrogKeyCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "jfrog-key",
		Short: "Manage the trusted key JFrog Evidence verifies cilock's evidence with",
	}
	cmd.AddCommand(jfrogKeyRegisterCmd())
	return cmd
}

func jfrogKeyRegisterCmd() *cobra.Command {
	var f jfrogFlags
	var pubPath, alias string
	cmd := &cobra.Command{
		Use:   "register --public-key FILE [--alias ALIAS]",
		Short: "Upload a public key to JFrog as a trusted key, under the alias attach sends as the keyid",
		Long: `Upload a PEM public key to the JFrog Platform's trusted keys
(POST /artifactory/api/security/keys/trusted), the keys the Evidence service
verifies evidence with. JFrog looks a signature's keyid up as the alias, so
the alias must be the keyid cilock writes: by default the keyid cilock
computes for this key (cilock keyid show). For a KMS key, whose envelopes carry
the KMS URI as the keyid, pass that URI as --alias.

Uploading needs an admin token.`,
		Example:       `  cilock attach jfrog-key register --jfrog-url https://acme.jfrog.io --public-key kms-pub.pem --alias awskms:///alias/provenance`,
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if pubPath == "" {
				return errors.New("--public-key is required")
			}
			raw, err := os.ReadFile(pubPath) //nolint:gosec // operator-named key file
			if err != nil {
				return err
			}
			pub, pubPEM, err := publicKeyOnly(raw)
			if err != nil {
				return fmt.Errorf("%s: %w", pubPath, err)
			}
			if alias == "" {
				if alias, err = cryptoutil.GeneratePublicKeyID(pub, crypto.SHA256); err != nil {
					return err
				}
			}
			c, err := f.client()
			if err != nil {
				return err
			}
			if err := c.RegisterKey(cmd.Context(), alias, pubPEM); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "registered %s with JFrog as trusted key %q\n", pubPath, alias)
			return err
		},
	}
	f.register(cmd, false)
	cmd.Flags().StringVar(&pubPath, "public-key", "", "PEM public key to register")
	cmd.Flags().StringVar(&alias, "alias", "", "alias to register it under (default: its cilock keyid)")
	return cmd
}
