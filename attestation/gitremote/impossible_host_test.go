// jade:ring local

package gitremote

import "testing"

// TestEveryBlankRemoteIsRefused: a remote of nothing but whitespace names no
// repository. It used to fall through to the local-path branch and be recorded
// verbatim, so the git attestor signed "   " as a remote. base-ancestry, which
// trimmed first, refused it; the parity test that moved base-ancestry onto
// this grammar (#9211) found the difference.
func TestEveryBlankRemoteIsRefused(t *testing.T) {
	for _, raw := range []string{"", " ", "   ", "\t", "\n", "\r\n", " \t\n ", "\v\f"} {
		verdict, recorded, reason := Record(raw)
		if verdict.Recordable() || recorded != "" {
			t.Errorf("Record(%q) = %v %q; a blank remote must be refused", raw, verdict, recorded)
		}
		if reason != ReasonAmbiguousAuthority {
			t.Errorf("Record(%q) reason %q, want %q", raw, reason, ReasonAmbiguousAuthority)
		}
	}
}

// TestEveryURLAuthorityHoldingWhitespaceOrControlIsRefused: no host contains a
// space or control byte, and the scp branch already refused one. The URL
// branch recorded "https://github.com --upload-pack=SECRET/r" verbatim. Swept
// over every scheme, every such byte, and every position in the authority,
// with and without userinfo (which is deleted, so a space there is harmless).
func TestEveryURLAuthorityHoldingWhitespaceOrControlIsRefused(t *testing.T) {
	bad := []string{" ", "\t", "\n", "\r", "\v", "\f", "\x00", "\x1f", "\x7f"}
	checked := 0
	for _, scheme := range []string{"https://", "http://", "ssh://", "git://", "ftp://", "file://"} {
		for _, b := range bad {
			for _, auth := range []string{
				"github.com" + b + "--upload-pack=SECRET",
				"git" + b + "hub.com",
				b + "github.com",
				"github.com:443" + b,
				"git@github.com" + b + "x",
			} {
				raw := scheme + auth + "/acme/api.git"
				checked++
				if verdict, recorded, _ := Record(raw); verdict.Recordable() {
					t.Errorf("Record(%q) recorded %q; a host holds no whitespace or control byte", raw, recorded)
				}
			}
		}
	}
	if checked < 250 {
		t.Fatalf("swept %d spellings; the cross product shrank", checked)
	}
	// Positive control: the same remotes without the byte survive, and a space
	// inside deleted userinfo does not cost the remote.
	for _, raw := range []string{
		"https://github.com/acme/api.git",
		"ssh://git@github.com:22/acme/api.git",
		"https://a b:tok@github.com/acme/api.git",
		"file:///srv/git/api.git",
	} {
		if verdict, _, _ := Record(raw); !verdict.Recordable() {
			t.Errorf("Record(%q) refused a remote whose host is clean", raw)
		}
	}
}

// TestEveryScpPathHoldingWhitespaceOrControlIsRefused: whitespace in an scp
// path is where a command line lives (`github.com:path --upload-pack=SECRET`
// passes every other scp rule). base-ancestry shipped this refusal in its
// forked grammar; the shared one now carries it. Local paths are exempt.
func TestEveryScpPathHoldingWhitespaceOrControlIsRefused(t *testing.T) {
	bad := []string{" ", "\t", "\n", "\r", "\v", "\f", "\x00", "\x1f", "\x7f"}
	checked := 0
	for _, auth := range []string{"github.com", "git@github.com", "git@[2001:db8::1]", "myserver"} {
		for _, b := range bad {
			for _, path := range []string{
				"path" + b + "--upload-pack=SECRET",
				"acme/My" + b + "Repo.git",
				b + "acme/api.git",
				"acme/api.git" + b,
			} {
				raw := auth + ":" + path
				checked++
				if verdict, recorded, _ := Record(raw); verdict.Recordable() {
					t.Errorf("Record(%q) recorded %q; an scp path holds no whitespace or control byte", raw, recorded)
				}
			}
		}
	}
	if checked < 140 {
		t.Fatalf("swept %d spellings; the cross product shrank", checked)
	}
	for _, raw := range []string{"/srv/git/My Repos/x.git", "git@github.com:acme/api.git", "git@github.com:"} {
		if verdict, _, _ := Record(raw); !verdict.Recordable() {
			t.Errorf("Record(%q) refused; the control must survive", raw)
		}
	}
}
