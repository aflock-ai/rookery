// jade:ring local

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

package nix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// A configuration input Nix would read that cannot be read in full leaves the
// effective settings unknowable, the store selector among them: the read is
// incomplete, and a gap says which input.
func TestUnreadableConfigurationIsIncomplete(t *testing.T) {
	big := func(t *testing.T) string {
		p := filepath.Join(t.TempDir(), "big.conf")
		pad := strings.Repeat("# padding padding padding padding padding padding padding\n", (maxConfBytes/58)+10)
		writeConf(t, p, pad+"store = ssh://h.example.org\n")
		fi, err := os.Stat(p)
		require.NoError(t, err)
		require.Greater(t, fi.Size(), int64(maxConfBytes))
		return p
	}
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, sys string, env map[string]string)
		names string
	}{
		{"oversized user file carrying a remote selector", func(t *testing.T, sys string, env map[string]string) { env["NIX_USER_CONF_FILES"] = big(t) }, "big.conf"},
		{"system file is a directory", func(t *testing.T, sys string, env map[string]string) {
			require.NoError(t, os.Mkdir(filepath.Join(sys, "nix.conf"), 0o755))
		}, "nix.conf"},
		{"malformed include", func(t *testing.T, sys string, env map[string]string) {
			writeConf(t, filepath.Join(sys, "nix.conf"), "include\n")
		}, "include"},
		{"missing required include", func(t *testing.T, sys string, env map[string]string) {
			writeConf(t, filepath.Join(sys, "nix.conf"), "include gone.conf\n")
		}, "gone.conf"},
		{"a line that is not an assignment", func(t *testing.T, sys string, env map[string]string) {
			writeConf(t, filepath.Join(sys, "nix.conf"), "this is not a setting\n")
		}, "not a setting"},
		{"include cycle", func(t *testing.T, sys string, env map[string]string) {
			writeConf(t, filepath.Join(sys, "nix.conf"), "include nix.conf\n")
		}, "nest deeper"},
		{"unusable NIX_CONF_DIR", func(t *testing.T, sys string, env map[string]string) { env["NIX_CONF_DIR"] = "   " }, "NIX_CONF_DIR"},
		{"unusable NIX_USER_CONF_FILES", func(t *testing.T, sys string, env map[string]string) { env["NIX_USER_CONF_FILES"] = "\t " }, "NIX_USER_CONF_FILES"},
		{"XDG_CONFIG_HOME set to nothing", func(t *testing.T, sys string, env map[string]string) { env["XDG_CONFIG_HOME"] = "" }, "XDG_CONFIG_HOME"},
		{"NIX_CONF_DIR set to nothing", func(t *testing.T, sys string, env map[string]string) { env["NIX_CONF_DIR"] = "" }, "NIX_CONF_DIR"},
	} {
		sys := t.TempDir()
		env := map[string]string{}
		c.setup(t, sys, env)
		tr, gaps := trustAt(t, sys, env)
		require.False(t, tr.complete, c.name)
		require.Contains(t, strings.Join(gaps, "\n"), c.names, c.name)
	}

	// Absent files are normal: Nix ignores them.
	tr, gaps := trustAt(t, t.TempDir(), map[string]string{"NIX_USER_CONF_FILES": filepath.Join(t.TempDir(), "absent.conf")})
	require.True(t, tr.complete)
	require.Empty(t, gaps)
}

// The whole read has a budget, so a small file that includes a large one many
// times cannot exhaust a runner.
func TestConfigurationReadHasACumulativeBudget(t *testing.T) {
	run := func(t *testing.T, main string, extra map[string]string) (Trust, []string) {
		sys := t.TempDir()
		writeConf(t, filepath.Join(sys, "nix.conf"), main)
		for name, content := range extra {
			writeConf(t, filepath.Join(sys, name), content)
		}
		return trustAt(t, sys, nil)
	}

	t.Run("many includes", func(t *testing.T) {
		tr, gaps := run(t, strings.Repeat("include inc.conf\n", 100), map[string]string{"inc.conf": "require-sigs = true\n"})
		require.False(t, tr.complete)
		require.Contains(t, strings.Join(gaps, "\n"), "budget")
		require.LessOrEqual(t, len(tr.Sources), maxConfIncludes+1, "the read stopped at the budget")
	})

	t.Run("many bytes", func(t *testing.T) {
		big := strings.Repeat("# padding padding padding padding padding padding padding\n", 10500) // under the per-file cap
		require.Less(t, len(big), maxConfBytes)
		tr, gaps := run(t, strings.Repeat("include big.conf\n", 8), map[string]string{"big.conf": big})
		require.False(t, tr.complete)
		require.Contains(t, strings.Join(gaps, "\n"), "budget")
	})

	t.Run("a modest configuration is within it", func(t *testing.T) {
		tr, gaps := run(t, "include a.conf\ninclude b.conf\n", map[string]string{"a.conf": "require-sigs = true\n", "b.conf": "trusted-users = root\n"})
		require.True(t, tr.complete)
		require.Empty(t, gaps)
	})
}

// A relative path in the configuration, NIX_CONF_DIR and NIX_USER_CONF_FILES
// included, means a path in the step's working directory, whatever directory
// cilock was started from. The launch directory holds a decoy at each path.
func TestRelativeConfigurationPathsResolveAgainstTheWorkingDirectory(t *testing.T) {
	remote := "store = ssh://h.example.org\n"
	decoy := "require-sigs = true\n"
	for _, c := range []struct {
		name  string
		place func(t *testing.T, dir, content string) map[string]string
	}{
		{"NIX_CONF_DIR", func(t *testing.T, dir, content string) map[string]string {
			writeConf(t, filepath.Join(dir, "conf", "nix.conf"), content)
			return map[string]string{"NIX_CONF_DIR": "conf"}
		}},
		{"NIX_USER_CONF_FILES", func(t *testing.T, dir, content string) map[string]string {
			writeConf(t, filepath.Join(dir, "ci", "nix.conf"), content)
			return map[string]string{"NIX_USER_CONF_FILES": "ci/nix.conf"}
		}},
		{"include in a file", func(t *testing.T, dir, content string) map[string]string {
			writeConf(t, filepath.Join(dir, "ci", "nix.conf"), "include extra/more.conf\n")
			writeConf(t, filepath.Join(dir, "ci", "extra", "more.conf"), content)
			return map[string]string{"NIX_USER_CONF_FILES": "ci/nix.conf"}
		}},
		{"include in NIX_CONFIG", func(t *testing.T, dir, content string) map[string]string {
			writeConf(t, filepath.Join(dir, "ci", "extra.conf"), content)
			return map[string]string{"NIX_CONFIG": "include ci/extra.conf"}
		}},
		{"XDG_CONFIG_HOME", func(t *testing.T, dir, content string) map[string]string {
			writeConf(t, filepath.Join(dir, "xdg", "nix", "nix.conf"), content)
			return map[string]string{"XDG_CONFIG_HOME": "xdg"}
		}},
		{"XDG_CONFIG_DIRS", func(t *testing.T, dir, content string) map[string]string {
			writeConf(t, filepath.Join(dir, "xdgdirs", "nix", "nix.conf"), content)
			return map[string]string{"XDG_CONFIG_HOME": filepath.Join(t.TempDir(), "none"), "XDG_CONFIG_DIRS": "xdgdirs"}
		}},
		{"HOME-derived configuration", func(t *testing.T, dir, content string) map[string]string {
			writeConf(t, filepath.Join(dir, "home", ".config", "nix", "nix.conf"), content)
			return map[string]string{"HOME": "home", "XDG_CONFIG_HOME": unset}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			base := t.TempDir()
			launch, wd := filepath.Join(base, "launch"), filepath.Join(base, "step")
			require.NoError(t, os.MkdirAll(launch, 0o755))
			require.NoError(t, os.MkdirAll(wd, 0o755))
			t.Chdir(launch)
			c.place(t, launch, decoy)
			env := c.place(t, wd, remote)

			tr, gaps := trustAtWD(t, t.TempDir(), wd, env)
			require.Empty(t, gaps)
			require.Equal(t, "ssh://h.example.org", tr.storeSel, "the step's file was read, not the launch directory's")
			require.NotEmpty(t, tr.Sources)
			for _, s := range tr.Sources {
				require.True(t, strings.HasPrefix(s.Path, wd) || s.Path == envConfig, "%s is recorded at the resolved path", s.Path)
			}
		})
	}
}

// If a relative path cannot be placed because the working directory is not
// known, nothing is guessed: a gap, and an incomplete read.
func TestRelativeConfigurationWithoutAWorkingDirectoryIsIncomplete(t *testing.T) {
	tr, gaps := trustAtWD(t, t.TempDir(), "", map[string]string{"NIX_USER_CONF_FILES": "ci/nix.conf"})
	require.False(t, tr.complete)
	require.Contains(t, strings.Join(gaps, "\n"), "working directory")
}

// Nix drops empty entries of a list of paths, so "/etc/xdg:" is one directory, not that one and the step's
// working directory. A checkout cannot contribute settings through the empty entry.
func TestEmptyEntriesOfPathListsAreSkipped(t *testing.T) {
	for _, name := range []string{"XDG_CONFIG_DIRS", "NIX_USER_CONF_FILES"} {
		t.Run(name, func(t *testing.T) {
			wd := t.TempDir()
			writeConf(t, filepath.Join(wd, "nix", "nix.conf"), "store = ssh://h.example.org\n")
			real := filepath.Join(t.TempDir(), "nix", "nix.conf")
			writeConf(t, real, "require-sigs = true\n")
			env := map[string]string{"XDG_CONFIG_DIRS": filepath.Dir(filepath.Dir(real)) + ":", "XDG_CONFIG_HOME": filepath.Join(t.TempDir(), "none")}
			if name == "NIX_USER_CONF_FILES" {
				env = map[string]string{"NIX_USER_CONF_FILES": ":" + real + "::"}
			}
			tr, gaps := trustAtWD(t, t.TempDir(), wd, env)
			require.Empty(t, gaps)
			require.Equal(t, []string{real}, paths(tr.Sources), "only the entry that is a path is read")
			require.Empty(t, tr.storeSel)
		})
	}
}

// With neither HOME nor XDG_CONFIG_HOME, Nix finds the home directory in the password database. The user
// configuration is then somewhere this reader did not look, so the read is not complete.
func TestUserConfigurationWithoutAHomeIsIncomplete(t *testing.T) {
	tr, gaps := trustAt(t, t.TempDir(), map[string]string{"HOME": unset, "XDG_CONFIG_HOME": unset})
	require.False(t, tr.complete)
	require.Contains(t, strings.Join(gaps, "\n"), "HOME")

	// A home directory, or a configuration home, settles it.
	tr, gaps = trustAt(t, t.TempDir(), map[string]string{"HOME": t.TempDir(), "XDG_CONFIG_HOME": unset})
	require.True(t, tr.complete)
	require.Empty(t, gaps)
}

// A setting is "name = value" with the equals sign a word of its own; anything else Nix refuses, and what
// Nix refuses is not recorded as read.
//
//nolint:misspell // Nix's own word
func TestSettingGrammarIsNixs(t *testing.T) {
	for _, bad := range []string{"trusted-users=root @wheel", "trusted-users =root", "trusted-users= root", "trusted-users", "trusted-users\u00a0=\u00a0root"} {
		sys := t.TempDir()
		writeConf(t, filepath.Join(sys, "nix.conf"), bad+"\n")
		tr, gaps := trustAt(t, sys, nil)
		require.False(t, tr.complete, bad)
		require.NotEmpty(t, gaps, bad)
		require.Empty(t, tr.Lines, bad)
	}
	sys := t.TempDir()
	writeConf(t, filepath.Join(sys, "nix.conf"), "trusted-users = root   @wheel\nsubstituters =\n")
	tr, gaps := trustAt(t, sys, nil)
	require.True(t, tr.complete)
	require.Empty(t, gaps)
	require.Equal(t, []nv{{"trusted-users", "root @wheel"}, {"substituters", ""}}, linesOf(tr, filepath.Join(sys, "nix.conf")))
}

// Once the budget is spent nothing more is opened, and the bytes of each file are charged as they are read,
// so a file never reads past what is left.
func TestBudgetIsChargedWhileReadingAndStopsTheRead(t *testing.T) {
	sys := t.TempDir()
	big := strings.Repeat("# padding padding padding padding padding padding padding\n", 10500) // under the per-file cap
	files := make([]string, 0, 8)
	for i := range 8 {
		p := filepath.Join(t.TempDir(), "u"+string(rune('a'+i))+".conf")
		writeConf(t, p, big)
		files = append(files, p)
	}
	tr, gaps := trustAt(t, sys, map[string]string{"NIX_USER_CONF_FILES": strings.Join(files, string(os.PathListSeparator))})
	require.False(t, tr.complete)
	n := 0
	for _, g := range gaps {
		if strings.Contains(g, "budget") {
			n++
		}
	}
	require.Equal(t, 1, n, "the read stops at the first file over budget; the rest are not opened: %v", gaps)
	require.LessOrEqual(t, len(tr.Sources)*len(big), maxConfTotalBytes)
}

// Words are split on ASCII whitespace, as Nix does. A no-break space inside a value is part of the word, so
// one Nix identity is not recorded as two.
func TestSettingWordsSplitOnASCIIWhitespaceOnly(t *testing.T) {
	sys := t.TempDir()
	writeConf(t, filepath.Join(sys, "nix.conf"), "trusted-users = alice\u00a0bob\t carol\n")
	tr, gaps := trustAt(t, sys, nil)
	require.True(t, tr.complete)
	require.Empty(t, gaps)
	require.Equal(t, []nv{{"trusted-users", "alice\u00a0bob carol"}}, linesOf(tr, filepath.Join(sys, "nix.conf")))
}

// An oversized file is charged to the budget before it is refused, so naming one file over and over cannot
// read more than the budget in all.
func TestOversizedFilesAreChargedToTheBudget(t *testing.T) {
	huge := filepath.Join(t.TempDir(), "huge.conf")
	writeConf(t, huge, strings.Repeat("#", maxConfBytes+10))
	list := make([]string, 0, 20)
	for range 20 {
		list = append(list, huge)
	}
	tr, gaps := trustAt(t, t.TempDir(), map[string]string{"NIX_USER_CONF_FILES": strings.Join(list, string(os.PathListSeparator))})
	require.False(t, tr.complete)
	over, spent := 0, 0
	for _, g := range gaps {
		switch {
		case strings.Contains(g, "within"):
			over++
		case strings.Contains(g, "budget"):
			spent++
		}
	}
	require.LessOrEqual(t, over*(maxConfBytes+1), maxConfTotalBytes, "each refusal read a byte over the file cap, and all of them fit the budget: %v", gaps)
	require.Equal(t, 1, spent, "then the budget is spent once and nothing more is opened: %v", gaps)
}
