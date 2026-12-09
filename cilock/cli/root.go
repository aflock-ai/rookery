// Copyright 2025 The Aflock Authors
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
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/pprof"
	"strings"

	"github.com/aflock-ai/rookery/attestation/archivista"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/keyguard"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/cilock/internal/telemetry"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/spf13/cobra"
)

// binaryName is the program's own name. It is the cobra root's Use (so it
// drives every usage string), the cache-directory name, the update-check tool
// id, and the program git is told to invoke for x509 signing — all of which
// must agree, because a user who renames the binary breaks the git config and
// a mismatched cache dir silently re-downloads the update manifest.
const binaryName = "cilock"

// errHelpAdvanced is returned from PersistentPreRunE when the user passed
// --help-advanced (without -h). It signals "help has been printed; stop
// without running the command and without treating this as a failure".
// Execute recognizes it and exits 0.
var errHelpAdvanced = errors.New("help requested via --help-advanced")

// reportTelemetry is telemetry.Report; a test swaps it to count the calls the
// root's post-run hook makes.
var reportTelemetry = telemetry.Report

func New() *cobra.Command { return newRoot(false) }

// newRoot builds the command tree. With daemonTools it builds the tree a
// cilockd MCP tool call runs (cli/daemon_mcp.go): the same commands and RunE
// functions, with the root's process hooks swapped for the daemon's. No CPU
// profile, no telemetry keyed on a human session, logs to the call's own
// stderr, and policy hardening always enforced, whatever the environment says.
// The daemon group is always present there, so the tool set never depends on
// an environment variable.
func newRoot(daemonTools bool) *cobra.Command {
	ro := &options.RootOptions{}
	var cpuProfileFile *os.File
	logger := newLogger()

	cmd := &cobra.Command{
		Use:   binaryName,
		Short: "Collect and verify attestations about your build environments",
		Long: `Collect and verify attestations about your build environments.

cilock checks cilock.dev at most once a day for a newer release and prints a
notice when one exists (never prompting, never blocking, never changing exit
codes). Set CILOCK_SKIP_VERSION_CHECK=1 to disable the check, e.g. in
air-gapped environments. CILOCK_DIST_BASE points the check (and install.sh)
at a mirror of cilock.dev.

CILOCK_SESSION_TTL (a Go duration such as 24h) bounds a stored session whose
token carries no expiry; the default is 720h. A token's own expiry always
wins, and an unset or invalid value keeps the default.

Set CILOCK_STATE_DIR to an existing canonical absolute 0700 directory to isolate
Cilock human-session and agent-credential stores without changing HOME. Explicit
state disables shared-session migration and jctl/keychain fallback, even when
the path is invalid. An invalid path fails; it never selects the default store.
Child Cilock processes (including Git signing) inherit this environment option.
The directory is credential state, not a general filesystem or network sandbox.`,
		DisableAutoGenTag: true,
		SilenceErrors:     true,
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			setArchivistaUserAgent(cmd)
			if daemonTools {
				return daemonToolPreRun(cmd, logger)
			}
			// `<cmd> --help-advanced` (without -h) parses normally and would
			// otherwise fall through to RunE. Intercept it here, render the
			// full help, and return the sentinel so Execute stops cleanly
			// (exit 0) instead of running the command.
			if adv, _ := cmd.Flags().GetBool(helpAdvancedFlag); adv {
				if err := cmd.Help(); err != nil {
					return err
				}
				cmd.SilenceUsage = true
				return errHelpAdvanced
			}
			if err := checkFlagUsage(cmd); err != nil {
				return err
			}
			return preRoot(cmd, ro, logger, &cpuProfileFile)
		},
		PersistentPostRun: func(cmd *cobra.Command, args []string) {
			if daemonTools {
				return
			}
			postRoot(ro, logger, cpuProfileFile)
			// Best-effort cross-property usage telemetry. No-op unless the user is
			// authenticated to a platform (see internal/telemetry); the platform
			// session identity (Email) is the join key linking this CLI run to the
			// same user's cilock.dev / testifysec.com web activity in the hub.
			// PersistentPostRun only fires on a successful run, so outcome=success.
			// An offline command sends nothing (#24880): telemetry would otherwise
			// report to the compiled-in platform whenever a credential for it is
			// stored, from a run told to stay off the network.
			if !commandIsOffline(cmd) {
				reportTelemetry(cmd.Name(), Version, "success")
			}
		},
	}

	log.SetLogger(logger)

	ro.AddFlags(cmd)
	cmd.PersistentFlags().Bool(helpAdvancedFlag, false, "Show the full flag listing, including advanced/rarely-used flags")
	_ = cmd.PersistentFlags().MarkHidden(helpAdvancedFlag)
	addVersionFlag(cmd)
	bindNoColor(cmd, logger)
	cmd.SetHelpFunc(conciseHelpFunc)
	addSubcommands(cmd, daemonTools || experimentalDaemonEnabled())
	addJSONAliases(cmd)
	markUsageErrors(cmd)
	return cmd
}

// versionFlag is the root's --version. It is declared here, not left to
// cobra, because cobra would also bind -v: `plan` already uses -v for
// --verbose, and a letter keeps one meaning across the tree (design CLI-2).
const versionFlag = "version"

// addVersionFlag makes `cilock --version` work (design CLI-3). It prints the
// first line of `cilock version`, "cilock <Version>", the line the release
// fan-out and the version-stamp guard match; the command keeps the commit,
// build time and embedded trust.
func addVersionFlag(cmd *cobra.Command) {
	cmd.Version = Version
	cmd.Flags().Bool(versionFlag, false, "Print the cilock version and exit (the version command adds the commit and embedded trust)")
	cmd.SetVersionTemplate(binaryName + " {{.Version}}\n")
}

// noColorFlag disables colour in log output, as NO_COLOR does (design CLI-9).
const noColorFlag = "no-color"

// bindNoColor binds --no-color straight to the logger's DisableColors with
// NO_COLOR as its default, so the switch holds from the moment pflag parses
// it and needs no hook that a failing command would skip. An explicit
// --no-color=false turns colour back on over NO_COLOR.
func bindNoColor(cmd *cobra.Command, logger *logrusLogger) {
	cmd.PersistentFlags().BoolVar(&logger.format.DisableColors, noColorFlag, logger.format.DisableColors,
		"Disable colour in log output (a non-empty NO_COLOR sets this too)")
}

// addSubcommands registers every top-level command on root. withDaemon adds
// the experimental cilockd group.
func addSubcommands(cmd *cobra.Command, withDaemon bool) {
	cmd.AddCommand(LoginCmd())
	cmd.AddCommand(EnrollCmd())
	cmd.AddCommand(AgentCmd())
	cmd.AddCommand(SessionCmd())
	cmd.AddCommand(LogoutCmd())
	cmd.AddCommand(WhoamiCmd())
	cmd.AddCommand(TokenCmd())
	cmd.AddCommand(GoalCmd())
	cmd.AddCommand(UseCmd())
	cmd.AddCommand(TrustCmd())
	cmd.AddCommand(DoctorCmd())
	cmd.AddCommand(SignCmd())
	cmd.AddCommand(VerifyCmd())
	cmd.AddCommand(VerifyBundleCmd())
	cmd.AddCommand(RunCmd())
	cmd.AddCommand(AttestCmd())
	cmd.AddCommand(CompletionCmd())
	cmd.AddCommand(VersionCmd())
	cmd.AddCommand(exitCodesTopicCmd())
	cmd.AddCommand(environmentTopicCmd())
	cmd.AddCommand(AttestorsCmd())
	cmd.AddCommand(PolicyCmd())
	cmd.AddCommand(LicenseCmd())
	cmd.AddCommand(KeyidCmd(), KyvernoCmd())
	cmd.AddCommand(BundleCmd())
	cmd.AddCommand(FetchCmd(), AttachCmd(), DownloadCmd())
	cmd.AddCommand(PlanCmd())
	cmd.AddCommand(ToolsCmd())
	cmd.AddCommand(GetCmd())
	cmd.AddCommand(GitCmd(), WorkspaceCmd())
	cmd.AddCommand(PushgateCmd())
	cmd.AddCommand(BuildCmd())
	// One `node` group: enroll and status always, plus the ALPS 2 Linux launcher
	// commands when CILOCK_EXPERIMENTAL_NODE=1. os.Getenv is cilock's
	// convention; the Viper-only rule is judge-api's (see attestation_size.go).
	node := NodeCmd()
	if exp := nodeCmd(); exp != nil && os.Getenv("CILOCK_EXPERIMENTAL_NODE") == "1" {
		node.AddCommand(exp.Commands()...)
		cmd.AddCommand(LaunchCmd())
	}
	cmd.AddCommand(node)
	cmd.AddCommand(SkillCmd())
	cmd.AddCommand(MCPCmd())
	if withDaemon {
		cmd.AddCommand(DaemonCmd())
	}
}

// executeArgs runs one command line. A word naming no subcommand of a group
// is refused first (unknownSubcommand), on a tree of its own; then a fresh
// tree runs the line.
func executeArgs(args []string) error {
	if err := unknownSubcommand(New(), args); err != nil {
		return err
	}
	root := New()
	root.SetArgs(args)
	return root.Execute()
}

func Execute() {
	// git starts a remote helper by name (git-remote-pushgate <remote> <url>)
	// and speaks its protocol on stdout: dispatch before Cobra, update checks,
	// logging or telemetry can write there.
	if IsPushgateTransportInvocation(os.Args[0]) {
		os.Exit(RunPushgateTransport(os.Args[1:], os.Stderr))
	}
	// Best-effort new-version check: runs concurrently with the command and
	// reports (stderr only) after the real output. It can neither prompt nor
	// change the exit code — see internal/updatecheck.
	upd := startUpdateCheck(os.Args[1:])
	err := executeArgs(os.Args[1:])
	commandrun.AwaitTraceTeardown()
	failed := err != nil && !errors.Is(err, errHelpAdvanced)
	if failed {
		// Log the command's real error BEFORE waiting on / printing the
		// update notice, so a failure is never delayed or visually buried
		// by version-check output.
		reportCommandError(err, func(line string) { log.Error(line) }, os.Stderr)
	}
	if notice := upd.Notice(); notice != "" {
		fmt.Fprintln(os.Stderr, notice) //nolint:gosec // G705: CLI notice to stderr, not an HTTP/HTML sink; every interpolated part is semver-validated or constant.
	}
	if failed {
		// The documented table (`cilock help exit-codes`): a policy verify
		// distinguishes a denial (1) from a verification that could not be
		// made (2), a usage error exits 64, every other failure exits 1.
		os.Exit(exitCodeFor(err))
	}
}

// reportCommandError writes a command failure to the terminal.
//
// Most cilock errors are one line and go through the logger, which stamps them
// level=error like every other failure. But a good number are structured —
// the attestation-size refusal lists the largest attestors with a remedy for
// each, and upload rejection, CI-trust registration and subject-candidate
// errors all end in an indented block of what to do next. logrus quotes the
// whole message, so a multi-line error arrives as one line with literal \n in
// it, which is the one rendering an operator cannot read. Since the block IS
// the message's value, the first line goes through the logger and the rest is
// written raw, unchanged and in order.
//
// logf and raw are injected so the split is testable without capturing the
// process's stderr; production passes log.Error and os.Stderr.
//
// A denied text-format verify carries its steps and externals
// (denialReport): they are printed under the first line, and the rest of the
// error, the same causes on one long line, is written only at debug level.
func reportCommandError(err error, logf func(string), raw io.Writer) {
	first, rest, found := strings.Cut(err.Error(), "\n")
	logf(first)
	var rejection *verifyRejectionError
	if errors.As(err, &rejection) && rejection.report != nil && rejection.Error() == err.Error() {
		debug := debugLogging()
		block, report := "", *rejection.report
		if found && debug {
			// The full text already ends with the hint.
			block, report.hint = escapeLines(rest, "\n")+"\n", ""
		}
		writeUntrusted(raw, block+denialReportText(&report, found && !debug))
		return
	}
	if !found {
		return
	}
	// The rest can carry text from a policy or evidence (an external's rego
	// deny message), so each line is escaped (escapeLine) and the block goes
	// through writeUntrusted. A line with nothing to escape is printed
	// unchanged, and err.Error() is not touched.
	writeUntrusted(raw, escapeLines(rest, "\n")+"\n")
}

func preRoot(cmd *cobra.Command, ro *options.RootOptions, logger *logrusLogger, cpuProfileFile **os.File) error {
	// Harden the process against extraction of in-memory secrets (the signing
	// key) by a same-UID local attacker — non-forgeable-provenance requires the
	// key to be unextractable while live. Applied as early as possible, before
	// any key is loaded, and process-wide. No-op on non-Linux dev machines.
	if st := keyguard.Protect(); st.Applied {
		log.Debugf("keyguard: process hardened (dumpable=%v yama=%d)", st.Dumpable, st.YamaPtraceScope)
	}

	if err := logger.SetLevel(effectiveLogLevel(cmd, ro.LogLevel)); err != nil {
		return fmt.Errorf("invalid log level: %w", err)
	}

	// Opt in to the #6266 policy-verification hardening (ENFORCE by default,
	// #6454) before any command logic can load, validate, or verify a policy.
	// The flag lives on the root persistent flag set; the executing subcommand
	// parses the same *pflag.Flag instance, so Changed is read there.
	mode := options.ResolveString(ro.PolicyHardening,
		cmd.Root().PersistentFlags().Changed(policyHardeningFlag),
		policyHardeningEnv, policyHardeningEnforce)
	if err := applyPolicyHardening(mode); err != nil {
		return err
	}

	// The shared-session path is deleted (decision 29, 2026-12-01); say so
	// to a caller that still sets its flag (design CLI-10).
	warnRetiredSharedSessionFn()

	if len(ro.CpuProfileFile) > 0 {
		f, err := os.Create(ro.CpuProfileFile)
		if err != nil {
			return fmt.Errorf("could not create CPU profile: %w", err)
		}
		*cpuProfileFile = f

		if err = pprof.StartCPUProfile(f); err != nil {
			return fmt.Errorf("could not start CPU profile: %w", err)
		}
	}

	return nil
}

// effectiveLogLevel lowers the default log level for a command whose run
// summary is short or none (#12581): the per-stage progress lines are most of
// what those modes exist to quiet. An explicit --log-level always wins, and an
// invalid --summary is left to the command's own PreRunE to refuse.
func effectiveLogLevel(cmd *cobra.Command, level string) string {
	if cmd.Root().PersistentFlags().Changed("log-level") {
		return level
	}
	f := cmd.Flags().Lookup(options.SummaryFlag)
	if f == nil {
		return level
	}
	mode, err := options.ResolveSummaryMode(f.Value.String(), f.Changed, os.Getenv)
	if err != nil {
		return level
	}
	return mode.DefaultLogLevel(level)
}

func postRoot(ro *options.RootOptions, logger *logrusLogger, cpuProfileFile *os.File) {
	if cpuProfileFile != nil {
		pprof.StopCPUProfile()
		if err := cpuProfileFile.Close(); err != nil {
			logger.l.Errorf("could not close cpu profile file: %v", err)
		}
	}

	if len(ro.MemProfileFile) > 0 {
		memProfileFile, err := os.Create(ro.MemProfileFile)
		if err != nil {
			logger.l.Errorf("could not create memory profile file: %v", err)
			return
		}

		defer func() {
			if err := memProfileFile.Close(); err != nil {
				logger.l.Errorf("failed to write memory profile to disk: %v", err)
			}
		}()

		runtime.GC()
		if err := pprof.WriteHeapProfile(memProfileFile); err != nil {
			logger.l.Errorf("could not write memory profile: %v", err)
		}
	}
}

func loadOutfile(outFilePath string) (*os.File, error) {
	if outFilePath == "" {
		return os.Stdout, nil
	}

	out, err := os.Create(outFilePath) //nolint:gosec // G304: outFilePath is from CLI flags
	if err != nil {
		return nil, fmt.Errorf("failed to create output file: %w", err)
	}

	return out, nil
}

// closeOutfile closes the file if it is not stdout. Callers should use this
// instead of directly closing the return value of loadOutfile to avoid
// accidentally closing the process stdout descriptor. (Security: closing
// stdout can cause subsequent writes to go to a re-opened fd, potentially
// leaking data to an unrelated file descriptor.)
func closeOutfile(f *os.File) {
	if f == nil || f == os.Stdout {
		return
	}
	if err := f.Close(); err != nil {
		log.Errorf("failed to write result to disk: %v", err)
	}
}

// setArchivistaUserAgent names this run on every Archivista request it makes
// (PDB-41): "cilock/<version> (<subcommand path>)". It reads the command path
// only, never args or flags.
func setArchivistaUserAgent(cmd *cobra.Command) {
	sub := strings.TrimPrefix(cmd.CommandPath(), cmd.Root().Name())
	archivista.SetProcessUserAgent(archivista.UserAgent("cilock", Version, sub))
}

// warnRetiredSharedSessionFn is what the root pre-run calls; a test replaces
// it to see that every command reaches it.
var warnRetiredSharedSessionFn = warnRetiredSharedSession

// warnRetiredSharedSession tells a caller whose environment still sets
// JUDGE_SHARED_SESSION, to any value, that it is retired, where credentials
// are read from now, and how to check which account is active: a session
// saved while the flag was on went to the shared store, which is not read.
func warnRetiredSharedSession() {
	if _, set := os.LookupEnv(auth.RetiredSharedSessionEnv); !set {
		return
	}
	path, err := auth.StorePath()
	if err != nil {
		path = "cilock's own credential store"
	}
	log.Warnf("%s is retired; credentials are read from %s; if you logged in or switched accounts while it was set, run `cilock whoami` to check the active account", auth.RetiredSharedSessionEnv, path)
}
