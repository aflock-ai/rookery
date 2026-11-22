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

package networkflows

import (
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	winStart = time.Date(2026, 11, 15, 14, 0, 0, 0, time.UTC)
	winEnd   = time.Date(2026, 11, 15, 15, 0, 0, 0, time.UTC)
	snapAt   = winEnd.Add(time.Minute)
)

const (
	logName   = "111122223333_vpcflowlogs_us-east-1_fl-0c0de0001_20261115T1450Z_abcd1234.log"
	pktHeader = "version account-id interface-id vpc-id srcaddr dstaddr pkt-srcaddr pkt-dstaddr srcport dstport protocol packets bytes start end action log-status flow-direction traffic-path instance-id pkt-dst-aws-service"
)

// rec is one packet-level record. The interface addresses (srcaddr/dstaddr) are
// always the node's 10.0.0.1 and 10.0.0.2: attribution must never read them.
type rec struct {
	src, dst        string
	sport, dport    int
	proto           int
	bytes           int
	min             int // start, minutes after the window start
	action, status  string
	dir, path, inst string
	service         string
}

func (r rec) line() string {
	def := func(s, d string) string {
		if s == "" {
			return d
		}
		return s
	}
	start := winStart.Add(time.Duration(r.min) * time.Minute).Unix()
	if st := def(r.status, "OK"); st != "OK" {
		// AWS writes "-" in every traffic column of a NODATA or SKIPDATA record.
		return fmt.Sprintf("2 1 eni-1 - - - - - - - - - - %d %d - %s - - - -", start, start+60, st)
	}
	return fmt.Sprintf("2 1 eni-1 vpc-0test 10.0.0.1 10.0.0.2 %s %s %d %d %d 10 %d %d %d %s %s %s %s %s %s",
		r.src, r.dst, r.sport, r.dport, func() int {
			if r.proto == 0 {
				return 6
			}
			return r.proto
		}(), r.bytes, start, start+60, def(r.action, "ACCEPT"), def(r.status, "OK"), def(r.dir, "egress"),
		def(r.path, "1"), def(r.inst, "i-1"), def(r.service, "-"))
}

// writeLog pads a packet-level log with a NODATA record at each end of the
// window, so it reads as covering the hour. A test about coverage uses writeRaw.
func writeLog(t *testing.T, header string, lines ...string) string {
	t.Helper()
	if header == pktHeader {
		var pad []string
		for m := 0; m < 60; m += 10 {
			pad = append(pad, rec{src: "-", dst: "-", status: "NODATA", min: m}.line())
		}
		lines = append(pad, lines...)
	}
	return writeRaw(t, header, lines...)
}

func writeRaw(t *testing.T, header string, lines ...string) string {
	t.Helper()
	dir := t.TempDir()
	body := header + "\n" + strings.Join(lines, "\n") + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, logName), []byte(body), 0o600))
	return dir
}

func pod(name, ip, ready string) string {
	cond := ""
	if ready != "" {
		cond = `{"type":"PodReadyToStartContainers","status":"True","lastTransitionTime":"` + ready + `"}`
	}
	return `{"metadata":{"name":"` + name + `-0","namespace":"ns","uid":"uid-` + name + `","ownerReferences":[{"kind":"StatefulSet","name":"` + name + `","controller":true}]},
	 "spec":{"containers":[{"env":[{"name":"DB_PASSWORD","value":"hunter2"}]}]},
	 "status":{"phase":"Running","podIP":"` + ip + `","conditions":[` + cond + `],
	 "containerStatuses":[{"state":{"running":{"startedAt":"2026-11-15T13:00:00Z"}}}]}}`
}

func writePods(t *testing.T, pods ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pods.json")
	require.NoError(t, os.WriteFile(p, []byte(`{"items":[`+strings.Join(pods, ",")+`]}`), 0o600))
	return p
}

const early = "2026-11-15T13:00:00Z"

func run(t *testing.T, dir, pods string, opts ...func(*Attestor)) (*Attestor, error) {
	t.Helper()
	a := New()
	WithFlowLogDir(dir)(a)
	WithPodsFile(pods)(a)
	WithPodsTakenAt(snapAt)(a)
	WithWindow(winStart, winEnd)(a)
	WithClusterVPCIDs("vpc-0test")(a)
	a.now = func() time.Time { return winEnd.Add(time.Hour) }
	for _, o := range opts {
		o(a)
	}
	ctx, err := attestation.NewContext("network-flows", []attestation.Attestor{a})
	require.NoError(t, err)
	return a, a.Attest(ctx)
}

func blindIDs(a *Attestor) []string {
	ids := make([]string, 0, len(a.BlindSpots))
	for _, b := range a.BlindSpots {
		ids = append(ids, b.ID)
	}
	return ids
}

func TestTwoFlowLogsNeedAnID(t *testing.T) {
	dir := writeLog(t, pktHeader)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "111122223333_vpcflowlogs_us-east-1_fl-0de0fa001_20261115T1450Z_ef567890.log"), []byte(pktHeader+"\n"), 0o600))
	_, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "fl-0c0de0001")
	assert.Contains(t, err.Error(), "fl-0de0fa001")
}

func TestParquetAndHeaderlessFilesAreRefused(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "1_vpcflowlogs_us-east-1_fl-0f0b_x_y.parquet"), []byte("PAR1"), 0o600))
	_, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is Parquet")

	dir2 := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir2, "1_vpcflowlogs_us-east-1_fl-0f0a_x_y.log"), []byte("2 1 eni 1.1.1.1 2.2.2.2 1 2 6 1 1 1 2 ACCEPT OK\n"), 0o600))
	_, err = run(t, dir2, writePods(t, pod("app", "10.0.1.5", early)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "header")
}

func TestSubjectsAreStableAcrossRuns(t *testing.T) {
	dir := writeLog(t, pktHeader, rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 1, min: 1}.line())
	pods := writePods(t, pod("app", "10.0.1.5", early))
	a1, err := run(t, dir, pods)
	require.NoError(t, err)
	a2, err := run(t, dir, pods)
	require.NoError(t, err)
	s1 := a1.Subjects()
	require.Len(t, s1, 1)
	assert.Equal(t, s1, a2.Subjects())
	for name := range s1 {
		assert.True(t, strings.HasPrefix(name, "network-flows://aws-vpc-flow-logs/fl-0c0de0001/2026-11-15T14:00:00Z/2026-11-15T15:00:00Z"), name)
	}
}

func TestRegistered(t *testing.T) {
	assert.Equal(t, "network-flows", New().Name())
	assert.Equal(t, "https://aflock.ai/attestations/network-flows/v0.2", New().Type())
	assert.NotNil(t, New().Schema())
	f, err := attestation.GetAttestor("network-flows")
	require.NoError(t, err)
	assert.Equal(t, Name, f.Name())
}

// No file names a log id: nothing can be tied to a log, so there is nothing to sign.
func TestDirectoryWithNoLogIDIsAnError(t *testing.T) {
	dir := t.TempDir()
	body := pktHeader + "\n" + rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 5, min: 2}.line() + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "vpc.log"), []byte(body), 0o600))
	_, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "names a flow log id")
}

// Round 8, critical 1: a second download of one S3 object ("... (1).log.gz") is read
// like any other file and named as a duplicate, so the doubled counts are explained
// by the predicate and no verdict is signed over them.
func TestDuplicateObjectCopiesAreObservedNotJudged(t *testing.T) {
	dir := writeLog(t, pktHeader, rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 10, min: 1}.line())
	body, err := os.ReadFile(filepath.Join(dir, logName))
	require.NoError(t, err)
	dup := strings.TrimSuffix(logName, ".log") + " (1).log"
	require.NoError(t, os.WriteFile(filepath.Join(dir, dup), body, 0o600))
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	assert.Equal(t, 2, a.Source.Objects)
	assert.Equal(t, uint64(20), a.Rows[0].Bytes, "both copies are read: the counts are raw")
	require.Len(t, a.Source.DuplicateObjects, 1)
	assert.Equal(t, []string{dup, logName}, a.Source.DuplicateObjects[0].Names)
	assert.True(t, a.Source.DuplicateObjects[0].IdenticalBytes)
	require.Len(t, a.Source.Files, 2)
	assert.Equal(t, a.Source.Files[0].SHA256, a.Source.Files[1].SHA256)
}

// A .log.gz beside its decompressed .log is the same object too.
func TestDecompressedCopyIsNamedAsDuplicate(t *testing.T) {
	dir := writeLog(t, pktHeader, rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 10, min: 1}.line())
	plain, err := os.ReadFile(filepath.Join(dir, logName))
	require.NoError(t, err)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, err = zw.Write(plain)
	require.NoError(t, err)
	require.NoError(t, zw.Close())
	require.NoError(t, os.WriteFile(filepath.Join(dir, logName+".gz"), buf.Bytes(), 0o600))
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	require.Len(t, a.Source.DuplicateObjects, 1)
	assert.Len(t, a.Source.DuplicateObjects[0].Names, 2)
	assert.False(t, a.Source.DuplicateObjects[0].IdenticalBytes, "the compressed and plain bytes differ")
	assert.Equal(t, uint64(20), a.Rows[0].Bytes, "both files contribute their records")
	sum := sha256.Sum256(buf.Bytes())
	for _, f := range a.Source.Files {
		if strings.HasSuffix(f.Name, ".gz") {
			assert.Equal(t, hex.EncodeToString(sum[:]), f.SHA256)
		}
	}
}

func TestDistinctObjectsAreNotDuplicates(t *testing.T) {
	dir := writeLog(t, pktHeader)
	other := "111122223333_vpcflowlogs_us-east-1_fl-0c0de0001_20261115T1500Z_ffff0000.log"
	require.NoError(t, os.WriteFile(filepath.Join(dir, other), []byte(pktHeader+"\n"), 0o600))
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	assert.Empty(t, a.Source.DuplicateObjects)
}

// Round 1: a name match is not proof of a copy. The same base name under two
// directories with different bytes is grouped and flagged as not identical.
func TestSameNameWithDifferentBytesIsNotFlaggedIdentical(t *testing.T) {
	dir := t.TempDir()
	for i, d := range []string{"a", "b"} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, d), 0o750))
		line := rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 10 + i, min: 1}.line()
		require.NoError(t, os.WriteFile(filepath.Join(dir, d, logName), []byte(pktHeader+"\n"+line+"\n"), 0o600))
	}
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	require.Len(t, a.Source.DuplicateObjects, 1)
	assert.False(t, a.Source.DuplicateObjects[0].IdenticalBytes)
}

// Round 1, critical 1 (reshaped round 13): a log with flow-direction but not the packet
// addresses is half packet-level. It is refused rather than read half-way.
func TestPartialPacketFieldsAreRefused(t *testing.T) {
	hdr := "version account-id interface-id vpc-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status flow-direction"
	start := winStart.Add(time.Minute).Unix()
	line := fmt.Sprintf("2 1 eni-1 vpc-0test 10.0.0.1 10.0.9.9 1 2 6 1 1 %d %d ACCEPT OK egress", start, start+60)
	_, err := run(t, writeRaw(t, hdr, line), writePods(t, pod("app", "10.0.1.5", early)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not all three")
}

// Round 7, critical 1: the pod list names no network, so the operator asserts the VPC
// and every OK record must be of it. A staging log read with a production snapshot
// (or the reverse) fails the run instead of signing rows under the wrong pod's UID.
func TestRecordOfAnotherVPCFailsTheRun(t *testing.T) {
	line := strings.Replace(rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 1, min: 1}.line(), "vpc-0test", "vpc-0stage", 1)
	_, err := run(t, writeRaw(t, pktHeader, line), writePods(t, pod("app", "10.0.1.5", early)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "vpc-0stage")
}

func TestLogWithoutAVPCIDFieldIsRefused(t *testing.T) {
	hdr := strings.Replace(pktHeader, " vpc-id", "", 1)
	_, err := run(t, writeRaw(t, hdr), writePods(t, pod("app", "10.0.1.5", early)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"vpc-id"`)
}

// Round 7 suggestion: a NODATA row with packet addresses contradicts its status.
func TestNoDataRecordWithPacketAddressesIsRefused(t *testing.T) {
	line := strings.Replace(rec{src: "-", dst: "-", status: "NODATA", min: 3}.line(), "- - - - - - - - - -", "- - - 10.0.1.5 10.0.9.9 - - - - -", 1)
	_, err := run(t, writeRaw(t, pktHeader, line), writePods(t, pod("app", "10.0.1.5", early)))
	require.Error(t, err)
}

// Round 2, critical 3: a requested boundary with a fraction is refused, and the
// default end is cut to the second, so the half-open window never moves.
func TestWindowWithAFractionOfASecondIsRefused(t *testing.T) {
	dir := writeLog(t, pktHeader, rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 1, min: 1}.line())
	pods := writePods(t, pod("app", "10.0.1.5", early))
	_, err := run(t, dir, pods, WithWindow(winStart, winEnd.Add(500*time.Millisecond)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "fraction")
	_, err = run(t, dir, pods, WithWindowLength(time.Hour+500*time.Millisecond))
	require.Error(t, err)
	a, err := run(t, dir, pods, func(a *Attestor) {
		a.windowEnd, a.explicitStart = time.Time{}, time.Time{}
		a.now = func() time.Time { return winEnd.Add(a.deliveryLag).Add(500 * time.Millisecond) }
	})
	require.NoError(t, err)
	assert.Equal(t, "2026-11-15T15:00:00Z", a.Window.End)
}

// Round 3, critical 1: an unidentified file does not supply the selected log's network.
func TestUnidentifiedFileDoesNotSupplyTheNetworkIdentity(t *testing.T) {
	dir := writeRaw(t, pktHeader, rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 1, min: 1}.line())
	body := pktHeader + "\n" + strings.Replace(rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 1, min: 120}.line(), "vpc-0test", "vpc-0prod", 1) + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "vpc.log"), []byte(body), 0o600))
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	assert.Equal(t, []string{"vpc-0test"}, a.Source.VPCIDs)
}

// Round 3, critical 2: a truncated status is an error, not NODATA.
func TestTruncatedLogStatusIsRefused(t *testing.T) {
	line := strings.Replace(rec{src: "-", dst: "-", min: 3}.line(), " OK ", " SKIPDAT ", 1)
	_, err := run(t, writeRaw(t, pktHeader, line), writePods(t, pod("app", "10.0.1.5", early)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "SKIPDAT")
}

// Round 3 suggestions: window bounds and the asserted snapshot time are kept exactly.
func TestWindowBoundsAreValidated(t *testing.T) {
	dir := writeLog(t, pktHeader, rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 1, min: 1}.line())
	pods := writePods(t, pod("app", "10.0.1.5", early))
	_, err := run(t, dir, pods, WithWindowLength(-time.Hour), func(a *Attestor) { a.explicitStart = time.Time{} })
	require.Error(t, err)
	_, err = run(t, dir, pods, WithDeliveryLag(-time.Minute))
	require.Error(t, err)
	_, err = run(t, dir, pods, WithWindow(winEnd, winStart))
	require.Error(t, err)
}

// Rethink round 4: one closed grammar for every column, whatever the record's status.
// A truncated or garbage value fails the run; it is never coerced to a default.
func TestEveryColumnOfARecordIsValidated(t *testing.T) {
	pods := writePods(t, pod("app", "10.0.1.5", early))
	good := rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 1, min: 1}.line()
	fields := strings.Fields(good)
	cols := strings.Fields(pktHeader)
	idx := map[string]int{}
	for i, c := range cols {
		idx[c] = i
	}
	for col, bad := range map[string]string{
		"action": "REJ", "log-status": "SKIPDAT", "flow-direction": "egres", "srcaddr": "10.0.1", "dstaddr": "x",
		"pkt-srcaddr": "10.0.1.", "pkt-dstaddr": "256.1.1.1", "srcport": "70000", "dstport": "-1", "protocol": "300",
		"packets": "x", "bytes": "1x", "start": "now", "end": "later", "traffic-path": "7x",
	} {
		f := append([]string{}, fields...)
		f[idx[col]] = bad
		_, err := run(t, writeRaw(t, pktHeader, strings.Join(f, " ")), pods)
		require.Error(t, err, col)
	}
	// end before start
	f := append([]string{}, fields...)
	f[idx["end"]] = "1"
	_, err := run(t, writeRaw(t, pktHeader, strings.Join(f, " ")), pods)
	require.Error(t, err)
	// a NODATA record with traffic in it
	nd := append([]string{}, fields...)
	nd[idx["log-status"]] = "NODATA"
	_, err = run(t, writeRaw(t, pktHeader, strings.Join(nd, " ")), pods)
	require.Error(t, err)
	// the good record parses
	_, err = run(t, writeRaw(t, pktHeader, good), pods)
	require.NoError(t, err)
}

func TestHeaderMustBeKnownAndUnique(t *testing.T) {
	pods := writePods(t, pod("app", "10.0.1.5", early))
	_, err := run(t, writeRaw(t, pktHeader+" mystery-field", "x"), pods)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mystery-field")
	_, err = run(t, writeRaw(t, pktHeader+" bytes", "x"), pods)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "twice")
}

// Round 5, critical 1: a download cut inside the last record is refused whether the
// cut leaves a plausible token ("S" for "S3") or not.
func TestFileCutShortIsRefused(t *testing.T) {
	dir := t.TempDir()
	line := rec{src: "10.0.1.5", dst: "52.216.0.9", sport: 1, dport: 443, bytes: 1, min: 1, service: "S3"}.line()
	cut := strings.TrimSuffix(line, "3") // ends after the "S", with no newline
	require.NoError(t, os.WriteFile(filepath.Join(dir, logName), []byte(pktHeader+"\n"+cut), 0o600))
	_, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no newline")
	_, err = run(t, writeRaw(t, pktHeader, strings.TrimSuffix(line, "3")+"3"), writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
}

func TestServiceTokenShape(t *testing.T) {
	line := strings.TrimSuffix(rec{src: "10.0.1.5", dst: "52.216.0.9", sport: 1, dport: 443, bytes: 1, min: 1, service: "S3"}.line(), "S3") + "s3!"
	_, err := run(t, writeRaw(t, pktHeader, line), writePods(t, pod("app", "10.0.1.5", early)))
	require.Error(t, err)
}

// Round 5, critical 3: every AWS field name is known, including the ECS ones.
func TestEveryDocumentedFieldNameIsAccepted(t *testing.T) {
	for _, f := range strings.Fields(`version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action
		log-status vpc-id subnet-id instance-id tcp-flags type pkt-srcaddr pkt-dstaddr region az-id sublocation-type sublocation-id
		pkt-src-aws-service pkt-dst-aws-service flow-direction traffic-path ecs-cluster-arn ecs-cluster-name ecs-container-instance-arn
		ecs-container-instance-id ecs-container-id ecs-second-container-id ecs-service-name ecs-task-definition-arn ecs-task-arn
		ecs-task-id reject-reason encryption-status`) {
		assert.True(t, awsKnownFields[f], f)
	}
}

// Round 5, critical 2: an unidentified file is signed with a name and a digest only.
func TestUnidentifiedFileCarriesNoRecordCount(t *testing.T) {
	dir := writeLog(t, pktHeader)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "vpc.log"), []byte(pktHeader+"\n"+rec{src: "10.0.1.5", dst: "10.0.9.9", min: 1}.line()+"\n"), 0o600))
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	b, err := json.Marshal(a.Source.UnidentifiedFiles)
	require.NoError(t, err)
	assert.NotContains(t, string(b), "records")
	assert.NotContains(t, string(b), "logId")
}

// Round 5 suggestion: an unrelated Parquet file does not abort a selected log; the
// selected log's own Parquet file still does.
func TestUnrelatedParquetFileIsIgnored(t *testing.T) {
	dir := writeLog(t, pktHeader, rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 1, min: 1}.line())
	require.NoError(t, os.WriteFile(filepath.Join(dir, "archive.parquet"), []byte("PAR1"), 0o600))
	_, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
}

// Round 6 suggestion: the copy suffix may sit before or after the extensions.
func TestCopySuffixBetweenExtensionsIsADuplicate(t *testing.T) {
	assert.Equal(t, objectKey("x.log.gz"), objectKey("x.log (1).gz"))
	assert.Equal(t, objectKey("x.log.gz"), objectKey("x (1).log.gz"))
	assert.NotEqual(t, objectKey("x.log.gz"), objectKey("y.log.gz"))
}

// Round 8, critical 2: a quiet log of another VPC cannot supply coverage. NODATA records
// are checked too, and ones with no vpc-id are counted.
func TestNoDataRecordOfAnotherVPCFailsTheRun(t *testing.T) {
	line := strings.Replace(rec{src: "-", dst: "-", status: "NODATA", min: 3}.line(), "eni-1 -", "eni-1 vpc-0stage", 1)
	_, err := run(t, writeRaw(t, pktHeader, line), writePods(t, pod("app", "10.0.1.5", early)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "vpc-0stage")
}

func TestNestedFileNamesAreSlashSeparated(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "logs"), 0o750))
	line := rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 1, min: 1}.line()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "logs", logName), []byte(pktHeader+"\n"+line+"\n"), 0o600))
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	assert.Equal(t, "logs/"+logName, a.Source.Files[0].Name)
}

func TestDanglingSymlinkOfAnUnrelatedFileDoesNotAbortTheRun(t *testing.T) {
	dir := writeLog(t, pktHeader, rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 1, min: 1}.line())
	require.NoError(t, os.Symlink(filepath.Join(dir, "missing"), filepath.Join(dir, "latest.log")))
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	assert.Empty(t, a.Source.UnidentifiedFiles, "a symlink is not followed or listed")
}

// Round 13: a symlink in the directory is never followed.
func TestSymlinkedFileIsNotFollowed(t *testing.T) {
	dir := writeLog(t, pktHeader, rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 1, min: 1}.line())
	secret := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(secret, []byte("hunter2-credential\n"), 0o600))
	require.NoError(t, os.Symlink(secret, filepath.Join(dir, "1_vpcflowlogs_us-east-1_fl-0c0de0001_x_y.log")))
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	assert.Equal(t, 1, a.Source.Objects)
}

func TestHeaderErrorDoesNotQuoteFileContents(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, logName), []byte("hunter2-credential-line\n"), 0o600))
	_, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "hunter2")
}

func TestByteTotalThatWrapsIsRefused(t *testing.T) {
	big := fmt.Sprint(uint64(math.MaxUint64))
	l1 := strings.Replace(rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 1, min: 1}.line(), " 10 1 ", " 10 "+big+" ", 1)
	l2 := rec{src: "10.0.1.5", dst: "10.0.9.9", sport: 1, dport: 2, bytes: 1, min: 2}.line()
	_, err := run(t, writeLog(t, pktHeader, l1, l2), writePods(t, pod("app", "10.0.1.5", early)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "64 bits")
}

func line(src, dst string, dport, bytes, min int, extra ...func(*rec)) string {
	r := rec{src: src, dst: dst, sport: 40000, dport: dport, bytes: bytes, min: min}
	for _, f := range extra {
		f(&r)
	}
	return r.line()
}

// Slice 1 decision (gov for Cole, 2026-11-20): the attestor never joins a pod. A
// row carries the capturing instance and interface and the packet addresses, and
// the pod list is only hashed.
func TestRowsAreRawAndCarryTheCapturingInterface(t *testing.T) {
	dir := writeLog(t, pktHeader,
		line("10.0.1.5", "10.0.9.9", 5432, 100, 1),
		line("10.0.1.5", "10.0.9.9", 5432, 50, 5, func(r *rec) { r.action = "REJECT" }))
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	require.Len(t, a.Rows, 1)
	r := a.Rows[0]
	assert.Equal(t, Row{InstanceID: "i-1", InterfaceID: "eni-1", Direction: "egress", Src: "10.0.1.5", Dst: "10.0.9.9", Port: 5432,
		Protocol: "tcp", TrafficPath: "1", Service: "-", Flows: 2, Packets: 20, Bytes: 150, Rejected: 1,
		FirstSeen: "2026-11-15T14:01:00Z", LastSeen: "2026-11-15T14:06:00Z"}, r)
	assert.Equal(t, uint64(2), a.Unattributed.Counted)
	assert.Equal(t, a.Source.RecordsRead, a.Unattributed.Total())
}

// The same source seen by two instances' interfaces, or in two directions, stays
// two rows: nothing is merged or de-duplicated across capture points.
func TestInstanceDirectionAndProtocolKeepRowsApart(t *testing.T) {
	dir := writeLog(t, pktHeader,
		line("10.0.1.5", "10.0.9.9", 53, 1, 1, func(r *rec) { r.inst = "i-a" }),
		line("10.0.1.5", "10.0.9.9", 53, 1, 2, func(r *rec) { r.inst = "i-b" }),
		line("10.0.9.9", "10.0.1.5", 53, 1, 3, func(r *rec) { r.dir = "ingress" }),
		line("10.0.1.5", "10.0.9.9", 53, 1, 4, func(r *rec) { r.proto = 17 }),
		line("10.0.1.5", "10.0.9.9", 0, 1, 5, func(r *rec) { r.proto = 1 }))
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	assert.Len(t, a.Rows, 5)
	protos := map[string]bool{}
	for _, r := range a.Rows {
		protos[r.Protocol] = true
	}
	assert.True(t, protos["icmp"] && protos["udp"] && protos["tcp"])
}

// Round-18 critical of the in-attestor join: a stale Running pod's released address
// reused by a new instance was signed under the old pod. No join, no such claim:
// the traffic is a row under the new instance and nothing names the old pod.
func TestReusedAddressIsARowUnderItsInstanceNotAPod(t *testing.T) {
	dir := writeLog(t, pktHeader, line("10.0.1.5", "10.0.9.9", 443, 7, 3, func(r *rec) { r.inst = "i-replacement" }))
	a, err := run(t, dir, writePods(t, pod("stale", "10.0.1.5", early)))
	require.NoError(t, err)
	require.Len(t, a.Rows, 1)
	assert.Equal(t, "i-replacement", a.Rows[0].InstanceID)
	b, err := json.Marshal(a.Result)
	require.NoError(t, err)
	assert.NotContains(t, string(b), "uid-stale")
	assert.NotContains(t, string(b), "stale-0")
	assert.Contains(t, blindIDs(a), "pod-attribution-in-policy")
}

func TestPodSnapshotIsHashedNotParsed(t *testing.T) {
	dir := writeLog(t, pktHeader, line("10.0.1.5", "10.0.9.9", 443, 7, 3))
	p := filepath.Join(t.TempDir(), "pods.json")
	body := []byte("not json at all, hunter2")
	require.NoError(t, os.WriteFile(p, body, 0o600))
	a, err := run(t, dir, p)
	require.NoError(t, err)
	sum := sha256.Sum256(body)
	assert.Equal(t, hex.EncodeToString(sum[:]), a.PodSnapshot.SHA256)
	assert.Equal(t, "operator-flag", a.PodSnapshot.TakenAtSource)
	assert.Equal(t, "2026-11-15T15:01:00Z", a.PodSnapshot.TakenAt)
	assert.True(t, a.Observed.PodSnapshotBeforeWindowEnd == false)
	b, err := json.Marshal(a.Result)
	require.NoError(t, err)
	assert.NotContains(t, string(b), "hunter2")
}

func TestMissingOrNonRegularPodSnapshotIsAnError(t *testing.T) {
	dir := writeLog(t, pktHeader, line("10.0.1.5", "10.0.9.9", 443, 7, 3))
	_, err := run(t, dir, filepath.Join(t.TempDir(), "absent.json"))
	require.Error(t, err)
	_, err = run(t, dir, t.TempDir())
	require.Error(t, err)
}

// Review of round 18, suggestion: relative inputs resolve against the attestation
// working directory, never the process directory.
func TestRelativeInputsResolveAgainstTheWorkingDirectory(t *testing.T) {
	root := t.TempDir()
	logs := filepath.Join(root, "flow-logs")
	require.NoError(t, os.MkdirAll(logs, 0o750))
	body := pktHeader + "\n" + line("10.0.1.5", "10.0.9.9", 443, 7, 3) + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(logs, logName), []byte(body), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(root, "pods.json"), []byte("a"), 0o600))
	a := New()
	WithFlowLogDir("flow-logs")(a)
	WithPodsFile("pods.json")(a)
	WithPodsTakenAt(snapAt)(a)
	WithWindow(winStart, winEnd)(a)
	WithClusterVPCIDs("vpc-0test")(a)
	ctx, err := attestation.NewContext("network-flows", []attestation.Attestor{a}, attestation.WithWorkingDir(root))
	require.NoError(t, err)
	require.NoError(t, a.Attest(ctx))
	require.Len(t, a.Rows, 1)
	sum := sha256.Sum256([]byte("a"))
	assert.Equal(t, hex.EncodeToString(sum[:]), a.PodSnapshot.SHA256)
}

func TestClusterVPCIsRequiredAndSigned(t *testing.T) {
	dir := writeLog(t, pktHeader, line("10.0.1.5", "10.0.9.9", 443, 7, 3))
	pods := writePods(t, pod("app", "10.0.1.5", early))
	_, err := run(t, dir, pods, WithClusterVPCIDs())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cluster-vpc-id")
	_, err = run(t, dir, pods, WithClusterVPCIDs("vpc-0test", "vpc-0other"))
	require.Error(t, err)
	a, err := run(t, dir, pods)
	require.NoError(t, err)
	assert.Equal(t, []string{"vpc-0test"}, a.PodSnapshot.ClusterVPCIDs)
	assert.Equal(t, []string{"vpc-0test"}, a.Source.VPCIDs)
}

func TestLogWithoutPacketFieldsSignsNoRows(t *testing.T) {
	hdr := "version account-id interface-id vpc-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status"
	start := winStart.Add(time.Minute).Unix()
	l := fmt.Sprintf("2 1 eni-1 vpc-0test 10.0.1.5 10.0.9.9 1 2 6 1 1 %d %d ACCEPT OK", start, start+60)
	a, err := run(t, writeRaw(t, hdr, l), writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	assert.Empty(t, a.Rows)
	assert.Equal(t, uint64(1), a.Unattributed.NoPacketAddresses)
	assert.Empty(t, a.AddressFields)
}

func TestEveryRecordLandsInOneBucket(t *testing.T) {
	dir := writeLog(t, pktHeader,
		line("10.0.1.5", "10.0.9.9", 443, 7, 3),
		line("10.0.1.5", "10.0.9.9", 443, 7, 70), // outside the window
		rec{src: "-", dst: "-", status: "SKIPDATA", min: 11}.line(),
		line("-", "-", 443, 7, 4))
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	assert.Equal(t, a.Source.RecordsRead, a.Unattributed.Total())
	assert.Equal(t, uint64(1), a.Unattributed.Counted)
	assert.Equal(t, uint64(1), a.Unattributed.OutsideWindow)
	assert.Equal(t, uint64(1), a.Unattributed.SkipData)
	assert.Equal(t, uint64(1), a.Unattributed.NoPacketAddresses)
	assert.Equal(t, uint64(6), a.Unattributed.NoData, "the six NODATA pads")
	assert.Equal(t, uint64(1), a.Observed.SkipDataInWindow)
}

func TestRowsAreOrderedAndSubjectsStable(t *testing.T) {
	dir := writeLog(t, pktHeader,
		line("10.0.1.5", "10.0.9.9", 443, 7, 3), line("10.0.1.5", "10.0.9.8", 443, 7, 3), line("10.0.1.4", "10.0.9.9", 443, 7, 3))
	pods := writePods(t, pod("app", "10.0.1.5", early))
	a1, err := run(t, dir, pods)
	require.NoError(t, err)
	a2, err := run(t, dir, pods)
	require.NoError(t, err)
	assert.Equal(t, a1.Rows, a2.Rows)
	assert.Equal(t, "10.0.1.4", a1.Rows[0].Src)
	assert.Equal(t, "10.0.9.8", a1.Rows[1].Dst)
	rowsJSON, err := json.Marshal(a1.Rows)
	require.NoError(t, err)
	sum := sha256.Sum256(rowsJSON)
	for _, ds := range a1.Subjects() {
		assert.Equal(t, hex.EncodeToString(sum[:]), ds[cryptoutil.DigestValue{Hash: crypto.SHA256}])
	}
}

func TestNoSignedFieldIsNull(t *testing.T) {
	dir := writeLog(t, pktHeader)
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	b, err := json.Marshal(a.Result)
	require.NoError(t, err)
	assert.NotContains(t, string(b), "null")
	assert.Empty(t, a.Rows)
	assert.Equal(t, 6, a.Observed.Coverage.SlicesWithRecords)
}

func TestWindowGapsAndLagAreObserved(t *testing.T) {
	dir := writeRaw(t, pktHeader, line("10.0.1.5", "10.0.9.9", 443, 7, 3))
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)), func(a *Attestor) { a.now = func() time.Time { return winEnd.Add(time.Minute) } })
	require.NoError(t, err)
	assert.Equal(t, 1, a.Observed.Coverage.SlicesWithRecords)
	assert.Len(t, a.Observed.Coverage.EmptySlices, 5)
	assert.True(t, a.Observed.WindowEndsInsideDeliveryLag)
}

func TestPredicateSignsNoVerdict(t *testing.T) {
	dir := writeLog(t, pktHeader, line("10.0.1.5", "10.0.9.9", 443, 7, 3))
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	b, err := json.Marshal(a.Result)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(b, &m))
	for _, k := range []string{"status", "ok", "complete", "verdict", "pods", "attribution"} {
		assert.NotContains(t, m, k)
	}
}

func TestDashPacketAddressIsNoPacketAddresses(t *testing.T) {
	a, err := run(t, writeLog(t, pktHeader, line("-", "10.0.9.9", 443, 7, 3)), writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	assert.Empty(t, a.Rows)
	assert.Equal(t, uint64(1), a.Unattributed.NoPacketAddresses)
}

func TestRequesterManagedInterfaceKeepsEmptyInstance(t *testing.T) {
	a, err := run(t, writeLog(t, pktHeader, line("10.0.1.5", "10.0.9.9", 443, 7, 3, func(r *rec) { r.inst = "-" })), writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	require.Len(t, a.Rows, 1)
	assert.Equal(t, "", a.Rows[0].InstanceID)
	assert.Equal(t, "eni-1", a.Rows[0].InterfaceID)
}

// Review round 1 (ta-a2), critical: the capturing interface is part of a row, so a
// log without interface-id, or an OK record with "-" there, is refused rather than
// merging two interfaces' records into one row.
func TestInterfaceIDIsRequired(t *testing.T) {
	pods := writePods(t, pod("app", "10.0.1.5", early))
	hdr := strings.Replace(pktHeader, " interface-id", "", 1)
	l := strings.Replace(line("10.0.1.5", "10.0.9.9", 443, 7, 3), " eni-1 ", " ", 1)
	_, err := run(t, writeRaw(t, hdr, l), pods)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"interface-id"`)
	dash := strings.Replace(line("10.0.1.5", "10.0.9.9", 443, 7, 3), " eni-1 ", " - ", 1)
	_, err = run(t, writeRaw(t, pktHeader, dash), pods)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "interface-id")
	// A NODATA record may say "-": it carries no traffic.
	nd := strings.Replace(rec{src: "-", dst: "-", status: "NODATA", min: 3}.line(), " eni-1 ", " - ", 1)
	_, err = run(t, writeRaw(t, pktHeader, nd), pods)
	require.NoError(t, err)
}

// Review round 1 (ta-a2), suggestion: the row limit fails at the first row past it,
// before the map holds them all.
func TestRowLimitFailsAtTheFirstRowPastIt(t *testing.T) {
	ag := newAggregator(winStart.Unix(), winEnd.Unix())
	for i := 0; i < maxRows; i++ {
		ag.rows[rowKey{src: fmt.Sprint(i)}] = &rowAgg{}
	}
	r := Record{Start: winStart.Unix() + 60, End: winStart.Unix() + 120, LogStatus: "OK", PacketLevel: true,
		Src: netip.MustParseAddr("10.0.1.5"), Dst: netip.MustParseAddr("10.0.9.9"), Protocol: 6, InterfaceID: "eni-1"}
	err := ag.add(r)
	require.Error(t, err)
	assert.Len(t, ag.rows, maxRows)
	assert.Equal(t, uint64(0), ag.un.Counted)
}

// Review round 2 (ta-a2), critical: a "-" flow-direction is signed verbatim.
func TestDashDirectionIsKeptVerbatim(t *testing.T) {
	a, err := run(t, writeLog(t, pktHeader, line("10.0.1.5", "10.0.9.9", 443, 7, 3, func(r *rec) { r.dir = "-" })), writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	require.Len(t, a.Rows, 1)
	assert.Equal(t, "-", a.Rows[0].Direction)
}

// Review round 2 (ta-a2), suggestion: an unreadable unidentified file says so,
// rather than carrying an empty digest.
func TestUnreadableUnidentifiedFileIsMarked(t *testing.T) {
	dir := writeLog(t, pktHeader, line("10.0.1.5", "10.0.9.9", 443, 7, 3))
	p := filepath.Join(dir, "vpc.log")
	require.NoError(t, os.WriteFile(p, []byte("x\n"), 0o000))
	if _, err := os.ReadFile(p); err == nil {
		t.Skip("this process can read a mode-000 file")
	}
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	require.Len(t, a.Source.UnidentifiedFiles, 1)
	assert.True(t, a.Source.UnidentifiedFiles[0].Unreadable)
	b, err := json.Marshal(a.Source.UnidentifiedFiles[0])
	require.NoError(t, err)
	assert.NotContains(t, string(b), "sha256")
}

// Review round 3 (ta-a2), suggestion: records that differ only in direction, or
// only in the capturing interface, are separate rows.
func TestDirectionOrInterfaceAloneKeepsRowsApart(t *testing.T) {
	pods := writePods(t, pod("app", "10.0.1.5", early))
	a, err := run(t, writeLog(t, pktHeader,
		line("10.0.1.5", "10.0.9.9", 443, 1, 3),
		line("10.0.1.5", "10.0.9.9", 443, 1, 4, func(r *rec) { r.dir = "ingress" })), pods)
	require.NoError(t, err)
	require.Len(t, a.Rows, 2)
	assert.NotEqual(t, a.Rows[0].Direction, a.Rows[1].Direction)

	other := strings.Replace(line("10.0.1.5", "10.0.9.9", 443, 1, 4), " eni-1 ", " eni-2 ", 1)
	a, err = run(t, writeLog(t, pktHeader, line("10.0.1.5", "10.0.9.9", 443, 1, 3), other), pods)
	require.NoError(t, err)
	require.Len(t, a.Rows, 2)
	assert.Equal(t, "eni-1", a.Rows[0].InterfaceID)
	assert.Equal(t, "eni-2", a.Rows[1].InterfaceID)
}

// Review round 3 (ta-a2), suggestion: the objects digest is length-prefixed, so a
// newline inside a file name cannot collide with a different inventory.
func TestObjectsDigestIsLengthPrefixed(t *testing.T) {
	dir := writeLog(t, pktHeader)
	a, err := run(t, dir, writePods(t, pod("app", "10.0.1.5", early)))
	require.NoError(t, err)
	f := a.Source.Files[0]
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d:%s%d:%s", len(f.Name), f.Name, len(f.SHA256), f.SHA256)
	assert.Equal(t, hex.EncodeToString(h.Sum(nil)), a.Source.ObjectsSHA256)
}
