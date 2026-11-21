// jade:ring local
//
// Copyright 2026 TestifySec, Inc.

package attestation

import "testing"

func TestSecretNames(t *testing.T) {
	n := NewSecretNames(DefaultSensitiveEnvList(), nil)
	for _, k := range []string{
		"GH_PAT", "GITHUB_PAT", "DEPLOY_KEY", "DB_PASS", "SSHPASS", "NPM_AUTH", "CI_JOB_JWT",
		"STRIPE_BEARER", "ENCRYPTION_KEY", "db_pwd", "GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY",
		"http.proxyPassword", "gpg.passphrase", "client-secret", "DATABASE_URL", "SENTRY_DSN",
	} {
		if !n.IsSecretVar(k) {
			t.Errorf("%q should be secret", k)
		}
	}
	for _, k := range []string{
		"PATH", "PWD", "OLDPWD", "HOME", "SHELL", "GOPATH", "MANPATH", "AUTHOR", "GIT_AUTHOR_NAME",
		"MONKEY_NAME", "SSH_AUTH_SOCK", "PATTERN", "KEYBOARD", "LANG", "pattern",
	} {
		if n.IsSecretVar(k) {
			t.Errorf("%q must not be secret", k)
		}
	}
	for _, k := range []string{"token.file", "TOKEN_PATH", "ssh-key-dir"} {
		if n.IsSecretKeyName(k) {
			t.Errorf("%q names a location, not a secret", k)
		}
	}
}

func TestSecretNamesUserListAndExclude(t *testing.T) {
	list := DefaultSensitiveEnvList()
	list["ACME_*"] = struct{}{}
	list["PWD"] = struct{}{} // an operator who asks for PWD gets PWD
	n := NewSecretNames(list, map[string]struct{}{"GITHUB_TOKEN": {}})
	if !n.IsSecretVar("ACME_ID") || !n.IsSecretVar("PWD") {
		t.Error("the operator's additions must apply")
	}
	if n.IsSecretVar("GITHUB_TOKEN") {
		t.Error("an excluded variable is not secret")
	}
	if !n.IsSecretKeyName("GITHUB_TOKEN") {
		t.Error("a key typed into a command stays secret whatever the exclude list says")
	}
	off := NewSecretNames(map[string]struct{}{}, nil)
	if !off.IsSecretVar("GITHUB_TOKEN") || off.IsSecretVar("DEPLOY_KEY") {
		t.Error("with the default list off only the core names remain")
	}
}
