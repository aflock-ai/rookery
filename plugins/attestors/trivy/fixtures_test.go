package trivy_test

import (
	"encoding/json"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/testkit"
	_ "github.com/aflock-ai/rookery/plugins/attestors/trivy" // register the trivy attestor
	"github.com/stretchr/testify/require"
)

// TestFixtures proves the trivy output contract against its recorded fixtures
// via the catalog testkit: the per-plugin smoke test for fast local iteration
// (the all-plugins harness in presets/all/catalogtest covers the same fixtures
// in CI). Hermetic: no real trivy run, the fixture input is a recorded report.
func TestFixtures(t *testing.T) {
	fxs, err := testkit.LoadFixtures("testdata/fixtures")
	if err != nil {
		t.Fatalf("load fixtures: %v", err)
	}
	if len(fxs) == 0 {
		t.Fatal("no fixtures found under testdata/fixtures")
	}
	for _, fx := range fxs {
		t.Run(fx.Name, func(t *testing.T) {
			res := testkit.RunAttestorWithFixture(t, fx)
			res.AssertContract(t, fx)
		})
	}
}

// The fs-vuln fixture's recording input, a requirements.txt pinning old
// releases with known critical CVEs, is not committed: a scan of this
// repository (the mint's push-trivy among them) would report it as the
// repository's own vulnerable dependency. Tests write it at run time from
// fsVulnRequirements, whose source no scanner reads as a lockfile.

var (
	trivyLive   = flag.Bool("trivy.live", false, "re-run the real trivy over the generated fs-vuln input (TestFsVulnLiveReverify); a missing trivy fails")
	fsVulnInput = flag.String("trivy.fsvuln.dir", "", "also write the fs-vuln recording input into this directory (record.sh)")
)

// fsVulnRequirements is the requirements.txt the fs-vuln fixture was recorded
// from. Name and version are joined at compile time so no line of this file
// is a requirements entry.
const fsVulnRequirements = "django" + pin + "1.2\n" +
	"flask" + pin + "0.5\n" +
	"requests" + pin + "2.5.0\n"

const pin = "=="

func writeFsVulnInput(t *testing.T, dir string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(fsVulnRequirements), 0o600))
}

// TestFsVulnRecordingInput holds the generated input to the recording: the
// packages trivy reported in the recorded run are exactly the ones the
// generated requirements.txt pins, so a re-record from it scans what the
// fixture recorded. With -trivy.fsvuln.dir it also writes the input there.
func TestFsVulnRecordingInput(t *testing.T) {
	if *fsVulnInput != "" {
		// record.sh: write the input for a new recording; the comparison
		// below is against the recording it is about to replace.
		writeFsVulnInput(t, *fsVulnInput)
		return
	}
	dir := t.TempDir()
	writeFsVulnInput(t, dir)
	raw, err := os.ReadFile(filepath.Join(dir, "requirements.txt"))
	require.NoError(t, err)
	var generated []string
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		name, version, ok := strings.Cut(line, pin)
		require.True(t, ok, "generated line %q is not name==version", line)
		generated = append(generated, name+"@"+version)
	}

	body, err := os.ReadFile(filepath.Join("testdata", "fixtures", "fs-vuln", "trivy-results.json"))
	require.NoError(t, err)
	var report struct {
		Results []struct {
			Target   string
			Packages []struct{ Name, Version string }
		}
	}
	require.NoError(t, json.Unmarshal(body, &report))
	var recorded []string
	for _, r := range report.Results {
		if r.Target != "requirements.txt" {
			continue
		}
		for _, p := range r.Packages {
			recorded = append(recorded, p.Name+"@"+p.Version)
		}
	}
	slices.Sort(generated)
	slices.Sort(recorded)
	require.NotEmpty(t, recorded, "the recorded run lists no requirements.txt packages")
	require.Equal(t, recorded, generated, "the generated input pins other packages than the recorded run scanned")
}

// fsVulnArgv is the trivy command the live gate runs. It is fixed here, not
// read from fixture.yaml, so a fixture cannot swap in a command that writes a
// passing report without running trivy; the recording must name the same.
var fsVulnArgv = []string{"trivy", "fs", "--format", "json", "--output", "trivy-results.json", "."}

// TestFsVulnLiveReverify is the fs-vuln fixture's live gate. The catalog's
// TestCatalogLiveReverify copies a committed recording-input, which this
// fixture does not have, so this runs the real trivy over the generated input
// and holds the fresh output to the contract. Opt in with -trivy.live (make
// catalog-verify-live passes it).
func TestFsVulnLiveReverify(t *testing.T) {
	if !*trivyLive {
		t.Skip("live re-verify not requested (-trivy.live)")
	}
	fx, err := testkit.LoadFixture(filepath.Join("testdata", "fixtures", "fs-vuln"))
	require.NoError(t, err)
	require.NotNil(t, fx.Recording)
	require.Equal(t, fsVulnArgv, fx.Recording.Argv, "fs-vuln was recorded with another command than the live gate runs")
	argv := fsVulnArgv
	_, err = exec.LookPath(argv[0])
	require.NoError(t, err, "%s is not installed", argv[0])

	work := t.TempDir()
	writeFsVulnInput(t, work)
	cmd := exec.Command(argv[0], argv[1:]...) //nolint:gosec // a fixed trivy command over a temp dir
	cmd.Dir = work
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "re-running %v:\n%s", argv, out)

	fresh := *fx
	fresh.InputPath = filepath.Join(work, filepath.Base(fx.InputPath))
	fresh.Recording = nil
	fresh.GoldenPath = ""
	res := testkit.RunAttestorWithFixture(t, &fresh)
	res.AssertContract(t, &fresh)
}
