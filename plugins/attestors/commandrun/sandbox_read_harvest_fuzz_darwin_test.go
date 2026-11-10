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

//go:build darwin

// jade:ring nightly

package commandrun

// A seeded fuzzer for the macOS read harvest: the Seatbelt file-read-data
// reports a traced build's workspace reads produce, carried through the
// machine-wide `log stream` into the attestation.
//
// INVARIANT. Every workspace file a process of the traced tree read before
// Attest returned is either an attributed file-read event in the attestation,
// or the attestation states a loss (a non-zero loss counter, or a refusal).
// And no read by a process OUTSIDE the tree is attributed to it.
//
// Ground truth does not come from the tracer: each reader appends the path to a
// ledger outside the workspace AFTER reading it, so a ledger line proves the
// read happened. The ledger is snapshotted when Attest returns; later lines
// (a detached reader still running) are out of scope for that attestation.
//
// Off by default: it is a measurement, minutes long and load-sensitive.
//
//	CILOCK_DARWIN_FUZZ=1 MACFZ_SEED=1 MACFZ_ITERS=12 go test -run TestDarwinReadHarvestFuzz -v
//
// MACFZ_SLOW_US=N throttles the collector: `log stream` is wrapped so its
// consumer sleeps N microseconds per line (root only: a non-admin user's sudo
// rule names /usr/bin/log exactly). MACFZ_RAWLOG=path tees the unthrottled
// stream there, so a loss the tracer never saw can be looked for in the raw
// records. MACFZ_ONLY=name runs one generated scenario.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
)

type readScenario struct {
	Name      string `json:"name"`
	Procs     int    `json:"procs"`     // parallel reader processes in the tree
	Files     int    `json:"files"`     // distinct files per reader
	Repeat    int    `json:"repeat"`    // times each reader re-reads its whole set
	Shared    bool   `json:"shared"`    // all readers read ONE file set (cross-pid duplicates)
	ExitFast  bool   `json:"exitFast"`  // readers exit right after their last read (no linger)
	Detached  int    `json:"detached"`  // double-forked readers, reparented away from the tree
	DetachMs  int    `json:"detachMs"`  // how long a detached reader waits before reading
	Churn     int    `json:"churn"`     // short-lived /usr/bin/true spawned beside the readers
	LongNames bool   `json:"longNames"` // 200-250 byte components, nested 3 deep
	Unicode   bool   `json:"unicode"`   // NFC/NFD, CJK, emoji, spaces, quotes in names
	Foreign   bool   `json:"foreign"`   // a concurrent traced session whose scope covers ours reads foreign-* files in our workspace
}

func fuzzEnvInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return v
	}
	return def
}

func genReadScenario(r *rand.Rand, i int) readScenario {
	sc := readScenario{
		Procs:     []int{1, 4, 16, 64}[r.Intn(4)],
		Files:     []int{4, 32, 200, 800}[r.Intn(4)],
		Repeat:    1 + r.Intn(3),
		Shared:    r.Intn(3) == 0,
		ExitFast:  r.Intn(2) == 0,
		Churn:     []int{0, 0, 200, 1000}[r.Intn(4)],
		LongNames: r.Intn(4) == 0,
		Unicode:   r.Intn(3) == 0,
		Foreign:   r.Intn(3) == 0,
	}
	if r.Intn(3) == 0 {
		sc.Detached = 1 + r.Intn(4)
		sc.DetachMs = []int{0, 50, 200, 1000}[r.Intn(4)]
	}
	// Keep one scenario's total reads bounded (the digest budget is 65536).
	for sc.Procs*sc.Files*sc.Repeat > 40000 {
		sc.Files /= 2
	}
	sc.Name = fmt.Sprintf("s%02d-p%d-f%d-r%d", i, sc.Procs, sc.Files, sc.Repeat)
	return sc
}

var unicodeParts = []string{"café", "café", "中文", "\U0001F600x", "a b", "q'uote", `dq"x`, "semi;colon", "dollar$x", "back\\slash"}

func fuzzName(r *rand.Rand, sc readScenario, k int) string {
	base := fmt.Sprintf("f%05d", k)
	if sc.Unicode {
		base = unicodeParts[r.Intn(len(unicodeParts))] + "-" + base
	}
	if sc.LongNames {
		pad := strings.Repeat("L", 200+r.Intn(40))
		return filepath.Join(pad+"a", pad+"b", pad+"-"+base)
	}
	return base
}

// readOutcome is one scenario's verdict line.
type readOutcome struct {
	Scenario       readScenario      `json:"scenario"`
	Seed           int64             `json:"seed"`
	Refused        string            `json:"refused,omitempty"`
	Ledger         int               `json:"ledgerPaths"`
	Seen           int               `json:"seenPaths"`
	Missing        int               `json:"missingPaths"`
	MissingSample  []string          `json:"missingSample,omitempty"`
	ForeignSeen    int               `json:"foreignAttributed"`
	LossCounters   map[string]uint64 `json:"lossCounters"`
	Gaps           map[string]int    `json:"gaps,omitempty"`
	Wall           float64           `json:"wallSeconds"`
	Unaccounted    int               `json:"unaccountedReads"` // missing reads beyond the declared unproven reads
	HeartbeatsLost uint64            `json:"heartbeatsLost"`
	RateExceeded   uint64            `json:"rateExceeded"`
	SilentLoss     bool              `json:"silentLoss"`
	Reparented     int               `json:"detachedReparented"` // detached readers seen running under launchd
}

func TestDarwinReadHarvestFuzz(t *testing.T) {
	if os.Getenv("CILOCK_DARWIN_FUZZ") != "1" {
		t.Skip("set CILOCK_DARWIN_FUZZ=1 to run the read-harvest fuzzer")
	}
	seed := int64(fuzzEnvInt("MACFZ_SEED", 1))
	iters := fuzzEnvInt("MACFZ_ITERS", 8)
	if us := fuzzEnvInt("MACFZ_SLOW_US", 0); us > 0 {
		installSlowCollector(t, us, os.Getenv("MACFZ_RAWLOG"))
	}
	only := os.Getenv("MACFZ_ONLY")
	for i := 0; i < iters; i++ {
		r := rand.New(rand.NewSource(seed*1000 + int64(i)))
		sc := genReadScenario(r, i)
		if only != "" && only != sc.Name {
			continue
		}
		t.Run(sc.Name, func(t *testing.T) { runReadScenario(t, sc, r, seed) })
	}
}

// installSlowCollector points the collector at a wrapper that throttles the
// stream's consumer. The wrapper's output is the real `log stream` output, so
// every provenance check still applies.
func installSlowCollector(t *testing.T, us int, raw string) {
	// The wrapper runs /usr/bin/log itself, without the collector's sudo rule
	// (which names /usr/bin/log exactly), so it needs to be allowed to stream
	// the log directly. Try exactly that, briefly, and skip when refused.
	if out, err := exec.Command("/usr/bin/log", "stream", "--timeout", "1s", "--predicate", `process == "macfz-no-such-process"`).CombinedOutput(); err != nil {
		t.Skipf("MACFZ_SLOW_US needs to stream the log directly: %v: %s", err, strings.TrimSpace(string(out)))
	}
	dir := t.TempDir()
	// One process holds cilock's end of the pipe: perl execs in place of the
	// wrapper shell and runs /usr/bin/log as ITS child, so the collector's
	// SIGKILL closes the pipe. A shell pipeline left log holding it, and the
	// session's stop path waits for EOF with no bound: it hung (measured).
	rawOpen, rawPrint := "", ""
	if raw != "" {
		rawOpen = fmt.Sprintf(`open(my $r, ">>", %s) or die; select($r); $| = 1; select(STDOUT);`, strconv.Quote(raw))
		rawPrint = `print $r $_;`
	}
	body := fmt.Sprintf("#!/bin/sh\nexec /usr/bin/perl -e '$| = 1; %s open(my $p, \"-|\", \"/usr/bin/log\", @ARGV) or die; "+
		"while (<$p>) { %s select(undef, undef, undef, %f); print; }' -- \"$@\"\n", rawOpen, rawPrint, float64(us)/1e6)
	w := filepath.Join(dir, "slowlog")
	if err := os.WriteFile(w, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	old := logToolPath
	logToolPath = w
	t.Cleanup(func() { logToolPath = old })
}

func runReadScenario(t *testing.T, sc readScenario, r *rand.Rand, seed int64) {
	parent, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ws := filepath.Join(parent, "ws")
	aux := filepath.Join(parent, "aux") // scripts, lists and the ledger: outside the workspace
	for _, d := range []string{ws, aux} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ledger := filepath.Join(aux, "ledger")
	mk := func(rel, body string) string {
		p := filepath.Join(ws, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	sets := make([][]string, sc.Procs+sc.Detached)
	for k := range sets {
		if sc.Shared && k > 0 {
			sets[k] = sets[0]
			continue
		}
		for j := 0; j < sc.Files; j++ {
			sets[k] = append(sets[k], mk(fuzzName(r, sc, k*100000+j), fmt.Sprintf("p%d f%d\n", k, j)))
		}
	}
	// Reader: read every listed file, then record it. A NUL-separated list
	// keeps any byte of a name (spaces, quotes) intact through the shell.
	reader := filepath.Join(aux, "reader.sh")
	linger := "/bin/sleep 0.3\n"
	if sc.ExitFast {
		linger = ""
	}
	writeAux(t, reader, "#!/bin/sh\nn=0\nwhile [ $n -lt \"$2\" ]; do n=$((n+1))\n"+
		"  /usr/bin/xargs -0 -n 64 /bin/sh -c 'for f; do /bin/cat \"$f\" >/dev/null && printf \"%s\\0\" \"$f\" >>\"$0\"; done' \"$3\" <\"$1\"\n"+
		"done\n"+linger, 0o755)
	var root strings.Builder
	root.WriteString("#!/bin/sh\n")
	if sc.Churn > 0 {
		fmt.Fprintf(&root, "( i=0; while [ $i -lt %d ]; do /usr/bin/true; i=$((i+1)); done ) &\n", sc.Churn)
	}
	for k := range sets {
		list := filepath.Join(aux, fmt.Sprintf("list%d", k))
		writeAux(t, list, strings.Join(sets[k], "\x00")+"\x00", 0o644)
		if k < sc.Procs {
			fmt.Fprintf(&root, "%s %s %d %s &\n", shq(reader), shq(list), sc.Repeat, shq(ledger))
		} else {
			// Double fork: the inner job belongs to a subshell that exits at
			// once, so the root's `wait` never waits for it and the reader is
			// reparented to launchd, still in the root's process group (the
			// group reap at exit may kill it before it reads). Each detached
			// reader appends its parent pid when it starts reading, so the
			// verdict can check that every one that ran was really reparented.
			fmt.Fprintf(&root, "( ( /bin/sleep %.3f; /bin/ps -o ppid= -p $(/bin/sh -c 'echo $PPID') >>%s; %s %s %d %s ) </dev/null >/dev/null 2>&1 & )\n",
				float64(sc.DetachMs)/1000, shq(ledger+".detach"), shq(reader), shq(list), sc.Repeat, shq(ledger))
		}
	}
	root.WriteString("wait\n")
	rootScript := filepath.Join(aux, "root.sh")
	writeAux(t, rootScript, root.String(), 0o755)

	var foreignDone chan error
	if sc.Foreign {
		foreignDone = startForeignSession(t, parent, ws)
	}
	start := time.Now()
	rc, err := retryUndecidedStrangers(t, undecidedAttempts, func() (*CommandRun, error) {
		_ = os.Remove(ledger)
		_ = os.Remove(ledger + ".detach")
		ctx, err := attestation.NewContext("read-fuzz", nil, attestation.WithWorkingDir(ws))
		if err != nil {
			t.Fatal(err)
		}
		rc := New(WithCommand([]string{"/bin/sh", rootScript}), WithTracing(true), WithSilent(true))
		err = rc.Attest(ctx)
		skipIfUntestable(t, err)
		return rc, err
	})
	wall := time.Since(start).Seconds()
	ledgerAtReturn, ledgerErr := readLedger(ledger)
	if foreignDone != nil {
		// The foreign session's own verdict does not matter, except that a
		// wrapped pid counter makes this scenario untestable for both.
		skipIfUntestable(t, <-foreignDone)
	}
	out := readOutcome{Scenario: sc, Seed: seed, Ledger: len(ledgerAtReturn), Wall: wall}
	ran, reparented := waitDetached(ledger+".detach", sc.Detached, time.Duration(sc.DetachMs)*time.Millisecond+2*time.Second)
	out.Reparented = reparented
	if ran != reparented {
		t.Errorf("scenario %d: %d of %d detached readers ran while still a child of the tree; the scenario did not exercise detachment", seed, ran-reparented, ran)
	}
	if err != nil {
		// Refusing is the fail-closed answer, not a finding by itself.
		out.Refused = firstLine(err.Error())
		logOutcome(t, out)
		return
	}
	if ledgerErr != nil {
		// The ledger is the ground truth: unread, every loss check would pass on zero expected reads.
		t.Fatalf("scenario %d: the read ledger could not be read: %v", seed, ledgerErr)
	}
	seen := map[string]bool{}
	for _, p := range rc.Processes {
		for _, ev := range p.SyscallEvents {
			if ev.Syscall == opFileRead {
				seen[ev.Path] = true
				if strings.Contains(filepath.Base(ev.Path), "foreign-") {
					out.ForeignSeen++
				}
			}
		}
	}
	var missing []string
	for p := range ledgerAtReturn {
		if !seen[p] {
			missing = append(missing, p)
		}
	}
	sort.Strings(missing)
	out.Seen, out.Missing = len(seen), len(missing)
	if len(missing) > 5 {
		out.MissingSample = missing[:5]
	} else {
		out.MissingSample = missing
	}
	d := rc.darwinTraceDiag
	out.LossCounters = map[string]uint64{
		"unprovenFileReadReports":    d.UnprovenFileReadReports,
		"unattributedReports":        d.UnattributedReports,
		"unprovenPids":               d.UnprovenPIDs,
		"unresolvedAncestry":         d.UnresolvedAncestry,
		"unobservedDescendants":      d.UnobservedDescendants,
		"reparentedAfterRoot":        d.ReparentedAfterRoot,
		"groupOnlyPids":              d.GroupOnlyPIDs,
		"unparsedRecords":            d.UnparsedRecords,
		"collectorRecordsUnreadable": d.CollectorRecordsUnreadable,
		"coalescedDuplicates":        d.CoalescedDuplicates,
		"fileReadReports":            d.FileReadReports,
	}
	if rc.Summary != nil && rc.Summary.Coverage != nil {
		out.Gaps = map[string]int{}
		for _, g := range rc.Summary.Coverage.Gaps {
			out.Gaps[string(g.Kind)] += int(g.Count)
		}
	}
	// A loss is stated only to the extent of the reads it declares: the
	// unproven-read counter counts READ reports withheld for want of a provable
	// pid. Exec/fork counters do not account for reads, and a concurrent
	// session's reports inflate them, so they cannot cover a missing read.
	out.Unaccounted = len(missing) - int(d.UnprovenFileReadReports)
	out.HeartbeatsLost = d.FileReadHeartbeatsLost
	out.RateExceeded = d.FileReadRateExceeded
	// A loss is declared when the heartbeats caught the channel dropping.
	out.SilentLoss = out.Unaccounted > 0 && d.FileReadHeartbeatsLost == 0 && d.FileReadRateExceeded == 0
	logOutcome(t, out)
	if out.SilentLoss {
		t.Errorf("SILENT LOSS: %d of %d ledgered workspace reads are absent and %d of them exceed the declared unproven reads; e.g. %q",
			len(missing), len(ledgerAtReturn), out.Unaccounted, out.MissingSample)
	}
	if out.ForeignSeen > 0 {
		t.Errorf("MISATTRIBUTION: %d reads by a concurrent foreign session were attributed to this tree", out.ForeignSeen)
	}
}

// startForeignSession runs a second traced session whose workspace is our
// workspace's PARENT, so its profile reports reads inside our workspace too,
// and has it read foreign-* files there while our session is live.
func startForeignSession(t *testing.T, parent, ws string) chan error {
	var files []string
	for i := 0; i < 200; i++ {
		p := filepath.Join(ws, fmt.Sprintf("foreign-%03d.txt", i))
		if err := os.WriteFile(p, []byte("foreign\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, shq(p))
	}
	done := make(chan error, 1)
	go func() {
		body := "i=0; while [ $i -lt 20 ]; do /bin/cat " + strings.Join(files, " ") + " >/dev/null; /bin/sleep 0.1; i=$((i+1)); done"
		ctx, err := attestation.NewContext("read-fuzz-foreign", nil, attestation.WithWorkingDir(parent))
		if err != nil {
			done <- err
			return
		}
		rc := New(WithCommand([]string{"/bin/sh", "-c", body}), WithTracing(true), WithSilent(true))
		// t.Skip cannot run off the test goroutine: the error goes back.
		done <- rc.Attest(ctx) // the caller runs skipIfUntestable(t, err) on it

	}()
	time.Sleep(300 * time.Millisecond) // let the foreign session's collector attach first
	return done
}

func readLedger(path string) (map[string]bool, error) {
	out := map[string]bool{}
	f, err := os.Open(path)
	if err != nil {
		return out, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	sc.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		for i, b := range data {
			if b == 0 {
				return i + 1, data[:i], nil
			}
		}
		if atEOF && len(data) > 0 {
			return len(data), data, nil
		}
		return 0, nil, nil
	})
	for sc.Scan() {
		out[sc.Text()] = true
	}
	return out, sc.Err()
}

func writeAux(t *testing.T, path, body string, mode os.FileMode) {
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'" }

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 400 {
		s = s[:400]
	}
	return s
}

func logOutcome(t *testing.T, o readOutcome) {
	b, _ := json.Marshal(o)
	t.Logf("MACFZ %s", b)
}

// TestDarwinFixedCostPhases splits the tracer's fixed per-run cost on `true`
// into the session's own phases, timed directly rather than inferred from log
// lines: start (collector launch + readiness canaries), the wrapped command,
// the drain canary, the quiet window, harvest, shutdown. CILOCK_DARWIN_FUZZ=1
// MACFZ_PHASE_N=20 go test -run TestDarwinFixedCostPhases -v
func TestDarwinFixedCostPhases(t *testing.T) {
	if os.Getenv("CILOCK_DARWIN_FUZZ") != "1" {
		t.Skip("set CILOCK_DARWIN_FUZZ=1")
	}
	n := fuzzEnvInt("MACFZ_PHASE_N", 20)
	for i := 0; i < n; i++ {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
		ph := map[string]float64{}
		t0 := time.Now()
		sess, err := startSandboxSession(darwinReadConfig{workdir: dir, enabled: true})
		if err != nil {
			t.Fatalf("start: %v", err)
		}
		ph["start"] = ms(time.Since(t0))
		t1 := time.Now()
		c := exec.Command("/usr/bin/true")
		c.Dir = dir
		sess.wrap(c)
		if err := c.Run(); err != nil {
			t.Fatalf("run: %v", err)
		}
		ph["command"] = ms(time.Since(t1))
		t2 := time.Now()
		if err := sess.canary("drain"); err != nil {
			t.Fatalf("drain canary: %v", err)
		}
		ph["drainCanary"] = ms(time.Since(t2))
		t3 := time.Now()
		sess.noteDrainBarrier()
		if err := sess.awaitQuiet(time.Now().Add(drainDeadline)); err != nil {
			t.Logf("quiet: %v", err)
		}
		ph["quietWindow"] = ms(time.Since(t3))
		t4 := time.Now()
		if _, err := sess.harvest(); err != nil {
			t.Logf("harvest: %v", err)
		}
		ph["harvest"] = ms(time.Since(t4))
		t5 := time.Now()
		sess.shutdown()
		ph["shutdown"] = ms(time.Since(t5))
		ph["total"] = ms(time.Since(t0))
		b, _ := json.Marshal(ph)
		t.Logf("MACFZPHASE %s", b)
	}
}

// TestDarwinReadBurstSingleProcess isolates the log channel from pid
// attribution: ONE long-lived process (perl) reads N distinct workspace files
// as fast as it can, then lingers, so every report names a live, provable pid.
// A read absent from the attestation with every loss counter at zero is a
// report the channel dropped without telling anyone.
// CILOCK_DARWIN_FUZZ=1 MACFZ_BURST="1000 5000 20000 60000" go test -run TestDarwinReadBurstSingleProcess -v
func TestDarwinReadBurstSingleProcess(t *testing.T) {
	if os.Getenv("CILOCK_DARWIN_FUZZ") != "1" {
		t.Skip("set CILOCK_DARWIN_FUZZ=1")
	}
	sizes := strings.Fields(os.Getenv("MACFZ_BURST"))
	if len(sizes) == 0 {
		sizes = []string{"1000", "5000", "20000"}
	}
	if us := fuzzEnvInt("MACFZ_SLOW_US", 0); us > 0 {
		installSlowCollector(t, us, os.Getenv("MACFZ_RAWLOG"))
	}
	for _, s := range sizes {
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		t.Run("n"+s, func(t *testing.T) {
			sc := readScenario{Name: "burst-n" + s, Procs: 1, Files: n, Repeat: 1}
			parent, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			ws := filepath.Join(parent, "ws")
			aux := filepath.Join(parent, "aux")
			for _, d := range []string{ws, aux} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			var names []string
			for i := 0; i < n; i++ {
				p := filepath.Join(ws, fmt.Sprintf("d%03d", i%500), fmt.Sprintf("b%06d", i))
				if i < 500 {
					if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				names = append(names, p)
			}
			list := filepath.Join(aux, "list")
			ledger := filepath.Join(aux, "ledger")
			writeAux(t, list, strings.Join(names, "\x00")+"\x00", 0o644)
			script := `$/ = "\0"; open(my $l, "<", $ARGV[0]) or die; open(my $g, ">>", $ARGV[1]) or die; select($g); $| = 1; ` +
				`while (my $f = <$l>) { chomp $f; open(my $h, "<", $f) or next; my $x = <$h>; close $h; print $g "$f\0"; } select(undef, undef, undef, 0.5);`
			start := time.Now()
			rc, err := retryUndecidedStrangers(t, undecidedAttempts, func() (*CommandRun, error) {
				_ = os.Remove(ledger)
				ctx, err := attestation.NewContext("read-burst", nil, attestation.WithWorkingDir(ws))
				if err != nil {
					t.Fatal(err)
				}
				rc := New(WithCommand([]string{"/usr/bin/perl", "-e", script, list, ledger}), WithTracing(true), WithSilent(true))
				err = rc.Attest(ctx)
				skipIfUntestable(t, err)
				return rc, err
			})
			wall := time.Since(start).Seconds()
			led, ledErr := readLedger(ledger)
			out := readOutcome{Scenario: sc, Ledger: len(led), Wall: wall}
			if err != nil {
				out.Refused = firstLine(err.Error())
				logOutcome(t, out)
				return
			}
			if ledErr != nil || len(led) != len(names) {
				// The one reader reads every file and records each read: anything else is a harness fault.
				t.Fatalf("burst %d: ground-truth ledger holds %d of %d reads (%v)", n, len(led), len(names), ledErr)
			}
			seen := map[string]bool{}
			for _, p := range rc.Processes {
				for _, ev := range p.SyscallEvents {
					if ev.Syscall == opFileRead {
						seen[ev.Path] = true
					}
				}
			}
			var missing []string
			for p := range led {
				if !seen[p] {
					missing = append(missing, p)
				}
			}
			sort.Strings(missing)
			d := rc.darwinTraceDiag
			out.Seen, out.Missing = len(seen), len(missing)
			if len(missing) > 5 {
				out.MissingSample = missing[:5]
			} else {
				out.MissingSample = missing
			}
			out.LossCounters = map[string]uint64{"unprovenFileReadReports": d.UnprovenFileReadReports, "unprovenPids": d.UnprovenPIDs,
				"unattributedReports": d.UnattributedReports, "coalescedDuplicates": d.CoalescedDuplicates,
				"collectorRecordsUnreadable": d.CollectorRecordsUnreadable, "unparsedRecords": d.UnparsedRecords, "fileReadReports": d.FileReadReports}
			out.Unaccounted = len(missing) - int(d.UnprovenFileReadReports)
			out.HeartbeatsLost = d.FileReadHeartbeatsLost
			out.RateExceeded = d.FileReadRateExceeded
			out.SilentLoss = out.Unaccounted > 0 && d.FileReadHeartbeatsLost == 0 && d.FileReadRateExceeded == 0
			logOutcome(t, out)
			if out.SilentLoss {
				t.Errorf("SILENT LOSS: %d of %d reads by one live process are missing, %d beyond the declared unproven reads; e.g. %q", len(missing), len(led), out.Unaccounted, out.MissingSample)
			}
		})
	}
}

// waitDetached waits (bounded) for the detached readers to record their
// parent pid and returns how many ran and how many of those ran under
// launchd (pid 1). A reader the group reap killed first never records.
func waitDetached(path string, want int, limit time.Duration) (ran, reparented int) {
	deadline := time.Now().Add(limit)
	for {
		b, _ := os.ReadFile(path)
		lines := strings.Fields(string(b))
		if len(lines) >= want || time.Now().After(deadline) {
			for _, l := range lines {
				if l == "1" {
					reparented++
				}
			}
			return len(lines), reparented
		}
		time.Sleep(50 * time.Millisecond)
	}
}
