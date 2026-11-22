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
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Field names the reader looks up more than once.
const (
	fieldSrcAddr    = "srcaddr"
	fieldDstAddr    = "dstaddr"
	fieldPktSrcAddr = "pkt-srcaddr"
	fieldPktDstAddr = "pkt-dstaddr"
)

// ProviderAWS names the AWS VPC flow log source in the predicate.
const ProviderAWS = "aws-vpc-flow-logs"

// awsRequired are the fields every record needs to be counted at all. interface-id
// names the capturing interface, which is part of every row's identity: without it
// records of two interfaces would merge into one row.
var awsRequired = []string{fieldSrcAddr, fieldDstAddr, "srcport", "dstport", "protocol", "packets", "bytes", "start", "end", "action", "log-status", "vpc-id", "interface-id"}

// awsLogIDRe finds the flow log id in an S3 object name:
// <account>_vpcflowlogs_<region>_<flow-log-id>_<yyyymmddThhmmZ>_<hash>.log.gz
var awsLogIDRe = regexp.MustCompile(`_vpcflowlogs_[^_]+_(fl-[0-9a-f]+)_`)

type awsFile struct {
	name string // path relative to the directory, the identity shown in errors
	path string
	id   string // the flow log id its name carries, empty when it carries none
}

// awsDirSource reads AWS VPC flow log text files from a directory. The S3
// transport (a later PR) lists and downloads into the same shape.
type awsDirSource struct {
	dir   string
	logID string // the id to read; empty means the only one present
}

// list selects the files of one flow log. Two flow logs often share a
// bucket (the default fields one and a packet-level one), so reading both would
// mix field sets: with no id given, more than one id present is an error that
// names them. Only files whose name carries the selected id are parsed. A file
// that names no id is listed (name and digest) and never read: its records cannot
// be tied to the log, so nothing is signed from them and it cannot abort the run.
//
//nolint:gocognit,gocyclo // one walk: classify each path, then pick the log
func (s awsDirSource) list() (selected, unidentified []awsFile, logID string, err error) {
	var all []awsFile
	ids := map[string]bool{}
	err = filepath.WalkDir(s.dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // a symlink or device is never followed: its target is not the operator's download
		}
		rel, _ := filepath.Rel(s.dir, p)
		rel = filepath.ToSlash(rel) // the same download signs the same manifest on every OS
		id := ""
		if m := awsLogIDRe.FindStringSubmatch(d.Name()); m != nil {
			id = m[1]
		}
		if s.logID != "" && id != "" && id != s.logID {
			return nil // another flow log
		}
		low := strings.ToLower(d.Name())
		if strings.HasSuffix(low, ".parquet") && id == "" {
			return nil // not plain text and not the selected log's: not a candidate
		}
		if strings.HasSuffix(low, ".parquet") {
			return fmt.Errorf("%s is Parquet: this version reads plain-text delivery (create the flow log with --file-format plain-text)", rel)
		}
		if !(strings.HasSuffix(low, ".log") || strings.HasSuffix(low, ".log.gz") || strings.HasSuffix(low, ".gz") || strings.HasSuffix(low, ".txt")) {
			return nil
		}
		if id != "" {
			ids[id] = true
		}
		all = append(all, awsFile{name: rel, path: p, id: id})
		return nil
	})
	if err != nil {
		return nil, nil, "", err
	}
	if len(all) == 0 {
		return nil, nil, "", fmt.Errorf("no flow log files under %s (log id %q)", s.dir, s.logID)
	}
	logID = s.logID
	if logID != "" && !ids[logID] {
		return nil, nil, "", fmt.Errorf("no file under %s names flow log %s, so none of its records was read", s.dir, logID)
	}
	if logID == "" {
		var list []string
		for id := range ids {
			list = append(list, id)
		}
		sort.Strings(list)
		switch {
		case len(list) > 1:
			return nil, nil, "", fmt.Errorf("%s holds more than one flow log (%s): pick one with the flow-log-id option", s.dir, strings.Join(list, ", "))
		case len(list) == 0:
			return nil, nil, "", fmt.Errorf("no file under %s names a flow log id (…_vpcflowlogs_<region>_fl-…_…), so no record can be tied to a flow log", s.dir)
		}
		logID = list[0]
	}
	sort.Slice(all, func(i, j int) bool { return all[i].name < all[j].name })
	for _, f := range all {
		if f.id == "" {
			unidentified = append(unidentified, f)
		} else {
			selected = append(selected, f)
		}
	}
	return selected, unidentified, logID, nil
}

// awsServiceRe is the shape of an AWS service token in pkt-dst-aws-service ("S3",
// "AMAZON", "DYNAMODB"). It cannot tell "S3" from a download cut after "S"; the
// newline check on the last line does that.
var awsServiceRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// lastByteReader remembers the last byte read, to tell a file that ends in a
// newline from one cut inside its final record.
type lastByteReader struct {
	r    io.Reader
	last byte
	n    int
}

func (l *lastByteReader) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	if n > 0 {
		l.last = p[n-1]
		l.n += n
	}
	return n, err
}

// fileDigest is the sha256 of a file's bytes, for a file that is listed and not read.
func fileDigest(path string) (string, error) {
	fh, err := os.Open(path) //nolint:gosec // path comes from walking the operator-supplied directory
	if err != nil {
		return "", err
	}
	defer func() { _ = fh.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, fh); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Records parses every file once, hashing the bytes it parses so the digest is
// of what was read and not of a second read of the path.
//
//nolint:gocognit // one pass over the files, then the duplicate groups
func (s awsDirSource) Records(emit func(Record) error) (SourceReport, error) {
	files, unidentified, logID, err := s.list()
	if err != nil {
		return SourceReport{}, err
	}
	rep := SourceReport{Provider: ProviderAWS, LogID: logID, Destination: "file", Objects: len(files), UnidentifiedFiles: []UnreadFile{}}
	for _, u := range unidentified {
		// A file that cannot be read is listed with no digest and marked unreadable:
		// it is not the selected log's and must not abort the run.
		sum, err := fileDigest(u.path)
		rep.UnidentifiedFiles = append(rep.UnidentifiedFiles, UnreadFile{Name: u.name, SHA256: sum, Unreadable: err != nil})
	}
	manifest := sha256.New()
	var fieldSet []string
	accounts, vpcs := map[string]bool{}, map[string]bool{}
	byKey := map[string][]int{} // object key -> indexes into rep.Files
	rep.Files = []FileInfo{}
	rep.DuplicateObjects = []DuplicateGroup{}
	for _, f := range files {
		fs, sum, n, skip, err := readAWSFile(f, fieldSet, func(r Record) error {
			if r.AccountID != "" {
				accounts[r.AccountID] = true
			}
			if r.VPCID != "" {
				vpcs[r.VPCID] = true
			}
			return emit(r)
		})
		if err != nil {
			return rep, err
		}
		if fieldSet == nil {
			fieldSet = fs
		}
		// Length-prefixed, so a newline in a file name cannot make two inventories hash alike.
		_, _ = fmt.Fprintf(manifest, "%d:%s%d:%s", len(f.name), f.name, len(sum), sum)
		rep.Files = append(rep.Files, FileInfo{Name: f.name, SHA256: sum, LogID: f.id, Records: n})
		k := objectKey(f.name)
		byKey[k] = append(byKey[k], len(rep.Files)-1)
		rep.RecordsRead += n
		rep.SkipData += skip
	}
	rep.FieldSet = fieldSet
	rep.AccountIDs, rep.VPCIDs = sortedSet(accounts), sortedSet(vpcs)
	var keys []string
	for k, idx := range byKey {
		if len(idx) > 1 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		g := DuplicateGroup{Names: []string{}, IdenticalBytes: true}
		for _, i := range byKey[k] { // list order, sorted by name
			g.Names = append(g.Names, rep.Files[i].Name)
			g.IdenticalBytes = g.IdenticalBytes && rep.Files[i].SHA256 == rep.Files[byKey[k][0]].SHA256
		}
		rep.DuplicateObjects = append(rep.DuplicateObjects, g)
	}
	rep.ObjectsSHA256 = hex.EncodeToString(manifest.Sum(nil))
	return rep, nil
}

// dupSuffixRe is the " (1)" a browser appends to a second download of one file.
var dupSuffixRe = regexp.MustCompile(`\s*\(\d+\)$`)

// objectKey is the identity of the S3 object a file is a copy of: its base name
// without the delivery or decompression extensions and without a browser's " (N)".
// Files with one key are named as duplicates in the predicate; none is dropped.
func objectKey(name string) string {
	base := strings.ToLower(filepath.Base(name))
	// A browser puts " (1)" before or after the extensions ("x (1).log.gz",
	// "x.log (1).gz"), so peel suffixes until none is left.
	for {
		next := dupSuffixRe.ReplaceAllString(base, "")
		for _, ext := range []string{".gz", ".log", ".txt"} {
			next = strings.TrimSuffix(next, ext)
		}
		if next == base {
			return base
		}
		base = next
	}
}

//nolint:gocognit,gocyclo // one pass: open, hash, header, records
func readAWSFile(f awsFile, want []string, emit func(Record) error) (fields []string, sum string, n, skip uint64, err error) {
	fh, err := os.Open(f.path) //nolint:gosec // path comes from walking the operator-supplied directory
	if err != nil {
		return nil, "", 0, 0, err
	}
	defer func() { _ = fh.Close() }()
	hash := sha256.New()
	br := bufio.NewReader(io.TeeReader(fh, hash))
	var r io.Reader = br
	if magic, perr := br.Peek(2); perr == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, zerr := gzip.NewReader(br)
		if zerr != nil {
			return nil, "", 0, 0, fmt.Errorf("%s: %w", f.name, zerr)
		}
		defer func() { _ = zr.Close() }()
		r = zr
	}
	lb := &lastByteReader{r: r}
	sc := bufio.NewScanner(lb)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var col map[string]int
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		if col == nil {
			var herr error
			if fields, col, herr = parseAWSHeader(text); herr != nil {
				return nil, "", 0, 0, fmt.Errorf("%s: %w", f.name, herr)
			}
			if want != nil && strings.Join(want, " ") != strings.Join(fields, " ") {
				return nil, "", 0, 0, fmt.Errorf("%s: field set differs from the other files of this flow log", f.name)
			}
			continue
		}
		rec, perr := parseAWSRecord(strings.Fields(text), col)
		if perr != nil {
			return nil, "", 0, 0, fmt.Errorf("%s:%d: %w", f.name, line, perr)
		}
		n++
		if rec.LogStatus == statusSkipData {
			skip++
		}
		if err := emit(rec); err != nil {
			return nil, "", 0, 0, err
		}
	}
	if err := sc.Err(); err != nil {
		return nil, "", 0, 0, fmt.Errorf("%s: %w", f.name, err)
	}
	// The hash covers what the TeeReader saw. Drain the rest so a trailing gzip
	// block that the parser did not need is still part of the digest.
	_, _ = io.Copy(io.Discard, br)
	if lb.n > 0 && lb.last != '\n' {
		return nil, "", 0, 0, fmt.Errorf("%s: the last line has no newline, so the file may be cut short (a truncated download)", f.name)
	}
	if col == nil {
		return nil, "", 0, 0, fmt.Errorf("%s: no header line (expected the field names on the first line)", f.name)
	}
	return fields, hex.EncodeToString(hash.Sum(nil)), n, skip, nil
}

// awsKnownFields are the fields AWS defines for a VPC flow log. A header with a
// name outside the set, or a repeated name, is not a flow log header the reader
// understands.
var awsKnownFields = func() map[string]bool {
	m := map[string]bool{}
	for _, f := range strings.Fields(`version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes
		start end action log-status vpc-id subnet-id instance-id tcp-flags type pkt-srcaddr pkt-dstaddr region az-id
		sublocation-type sublocation-id pkt-src-aws-service pkt-dst-aws-service flow-direction traffic-path
		ecs-cluster-arn ecs-cluster-name ecs-container-instance-arn ecs-container-instance-id ecs-container-id
		ecs-second-container-id ecs-service-name ecs-task-definition-arn ecs-task-arn ecs-task-id reject-reason encryption-status`) {
		m[f] = true
	}
	return m
}()

func parseAWSHeader(line string) ([]string, map[string]int, error) {
	fields := strings.Fields(line)
	col := make(map[string]int, len(fields))
	for i, f := range fields {
		if _, dup := col[f]; dup {
			return nil, nil, fmt.Errorf("header names %q twice", f)
		}
		col[f] = i
	}
	if _, ok := col[fieldSrcAddr]; !ok {
		return nil, nil, errors.New("no header line: the first line does not name the fields")
	}
	for _, f := range fields {
		if !awsKnownFields[f] {
			return nil, nil, fmt.Errorf("header field %q is not a VPC flow log field the reader knows", f)
		}
	}
	for _, f := range awsRequired {
		if _, ok := col[f]; !ok {
			return nil, nil, fmt.Errorf("flow log has no %q field", f)
		}
	}
	// The packet fields come together or not at all: a log with some of them would
	// have its records read half-way.
	n := 0
	for _, f := range []string{fieldPktSrcAddr, fieldPktDstAddr, "flow-direction"} {
		if _, ok := col[f]; ok {
			n++
		}
	}
	if n != 0 && n != 3 {
		return nil, nil, errors.New("flow log has some of pkt-srcaddr, pkt-dstaddr and flow-direction but not all three")
	}
	return fields, col, nil
}

// parseAWSRecord reads one record against a closed grammar. Every column that the
// reader uses is checked whatever the record's status: a value outside the grammar
// (a truncated token, a garbage address) fails the run, never a default. "-" is
// accepted only where AWS writes it.
//
//nolint:gocognit,gocyclo,funlen // one field after another; each can be absent
func parseAWSRecord(v []string, col map[string]int) (Record, error) {
	get := func(name string) string {
		i, ok := col[name]
		if !ok || i >= len(v) {
			return ""
		}
		return v[i]
	}
	if len(v) != len(col) {
		return Record{}, fmt.Errorf("record has %d columns, header has %d", len(v), len(col))
	}
	rec := Record{LogStatus: get("log-status")}
	switch rec.LogStatus {
	case "OK", "NODATA", statusSkipData:
	default:
		return Record{}, fmt.Errorf("log-status %q is not OK, NODATA or SKIPDATA (a truncated file?)", rec.LogStatus)
	}
	var err error
	if rec.Start, err = strconv.ParseInt(get("start"), 10, 64); err != nil {
		return Record{}, fmt.Errorf("bad start %q", get("start"))
	}
	if rec.End, err = strconv.ParseInt(get("end"), 10, 64); err != nil {
		return Record{}, fmt.Errorf("bad end %q", get("end"))
	}
	if rec.End < rec.Start {
		return Record{}, fmt.Errorf("end %d is before start %d", rec.End, rec.Start)
	}
	if v := get("account-id"); v != "-" {
		rec.AccountID = v
	}
	if v := get("vpc-id"); v != "-" {
		rec.VPCID = v
	}
	_, hasSrc := col[fieldPktSrcAddr]
	_, hasDst := col[fieldPktDstAddr]
	_, hasDir := col["flow-direction"]
	rec.PacketLevel = hasSrc && hasDst && hasDir
	if rec.LogStatus != "OK" {
		// NODATA and SKIPDATA records carry "-" in the traffic columns: anything
		// else is a record the reader does not understand.
		for _, name := range []string{fieldSrcAddr, fieldDstAddr, "srcport", "dstport", "protocol", "packets", "bytes", "action", fieldPktSrcAddr, fieldPktDstAddr, "flow-direction"} {
			if _, present := col[name]; present && get(name) != "-" {
				return Record{}, fmt.Errorf("%s record has %s %q, expected -", rec.LogStatus, name, get(name))
			}
		}
		return rec, nil
	}
	sp, err1 := strconv.ParseUint(get("srcport"), 10, 16)
	dp, err2 := strconv.ParseUint(get("dstport"), 10, 16)
	proto, err3 := strconv.ParseUint(get("protocol"), 10, 8)
	pk, err4 := strconv.ParseUint(get("packets"), 10, 64)
	by, err5 := strconv.ParseUint(get("bytes"), 10, 64)
	for _, e := range []error{err1, err2, err3, err4, err5} {
		if e != nil {
			return Record{}, fmt.Errorf("bad numeric field: %w", e)
		}
	}
	rec.SrcPort, rec.DstPort, rec.Protocol, rec.Packets, rec.Bytes = uint16(sp), uint16(dp), uint8(proto), pk, by
	for _, name := range []string{fieldSrcAddr, fieldDstAddr} {
		if _, err := netip.ParseAddr(get(name)); err != nil {
			return Record{}, fmt.Errorf("bad %s %q", name, get(name))
		}
	}
	switch rec.Action = get("action"); rec.Action {
	case "ACCEPT", "REJECT":
	default:
		return Record{}, fmt.Errorf("action %q is not ACCEPT or REJECT (a truncated file?)", rec.Action)
	}
	if rec.PacketLevel {
		// "-" means the field does not apply to this record: the address stays unset
		// and the record falls out as having no pod address. Anything else must parse.
		for name, dst := range map[string]*netip.Addr{fieldPktSrcAddr: &rec.Src, fieldPktDstAddr: &rec.Dst} {
			if get(name) == "-" {
				continue
			}
			a, err := netip.ParseAddr(get(name))
			if err != nil {
				return Record{}, fmt.Errorf("bad %s %q", name, get(name))
			}
			*dst = a
		}
	}
	if hasDir {
		switch d := get("flow-direction"); d {
		case dirEgress, dirIngress, "-":
			// Kept verbatim: "-" is the log's own value and a row carries it as such.
			rec.Direction = d
		default:
			return Record{}, fmt.Errorf("flow-direction %q is not ingress, egress or -", d)
		}
	}
	if _, ok := col["instance-id"]; ok {
		if id := get("instance-id"); id != "-" {
			rec.InstanceID = id
		}
	}
	// An OK record is always logged at an interface. "-" there would merge records
	// of different interfaces into one row, so it is refused.
	if rec.InterfaceID = get("interface-id"); rec.InterfaceID == "-" || rec.InterfaceID == "" {
		return Record{}, errors.New("an OK record has no interface-id: its capturing interface is part of the row")
	}
	if _, ok := col["traffic-path"]; ok {
		tp := get("traffic-path")
		if _, err := strconv.ParseUint(tp, 10, 8); err != nil && tp != "-" {
			return Record{}, fmt.Errorf("traffic-path %q is not a number or -", tp)
		}
		rec.TrafficPath = tp
	}
	if _, ok := col["pkt-dst-aws-service"]; ok {
		// Carried verbatim, "-" included, so a row says what the log said and a
		// log without the column is told apart from one that wrote "-".
		s := get("pkt-dst-aws-service")
		if s != "-" && !awsServiceRe.MatchString(s) {
			return Record{}, fmt.Errorf("pkt-dst-aws-service %q is not an AWS service token (a truncated file?)", s)
		}
		rec.DstService = s
	}
	return rec, nil
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
