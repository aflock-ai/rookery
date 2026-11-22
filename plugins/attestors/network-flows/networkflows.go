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

// Package networkflows is a rookery attestor that signs what a cloud flow log
// recorded: raw rows, with no pod, owner or peer classification.
//
// Slice 1 signs observations only, and no verdict (no status, ok or complete). A
// row is what one capturing interface (instance, interface) logged for one source
// address, destination address, destination port and protocol, with the log's own
// direction, service and traffic-path values and the packets, bytes, flow count
// and rejected count in the window. The attestation also signs the sha256 of the
// pod snapshot the operator supplied, and never reads it: pod attribution is a
// policy decision, made where the cluster is known. Everything the attestor could
// not read into a row is counted in Unattributed or named in BlindSpots.
//
// Predicate type: https://aflock.ai/attestations/network-flows/v0.2
// Design: docs/design/planned/network-flows-fail-closed.md
package networkflows

import (
	"crypto"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/invopop/jsonschema"
)

//go:embed detector.yaml
var detectorYAML []byte

const (
	Name    = "network-flows"
	Type    = "https://aflock.ai/attestations/network-flows/v0.2"
	RunType = attestation.PostProductRunType

	// DefaultWindow is how much traffic one attestation covers.
	DefaultWindow = time.Hour
	// DefaultDeliveryLag is how far before now the window ends: AWS delivers to S3
	// in about ten minutes, best effort, so a window that ends now is still being
	// written.
	DefaultDeliveryLag = 10 * time.Minute
)

var (
	_ attestation.Attestor  = &Attestor{}
	_ attestation.Subjecter = &Attestor{}
)

// Window is the time the records cover: a record counts when it started in [Start, End).
type Window struct {
	Start              string `json:"start"`
	End                string `json:"end"`
	DeliveryLagSeconds int    `json:"deliveryLagSeconds"`
}

// SourceInfo says which log was read and which bytes.
type SourceInfo struct {
	Provider      string   `json:"provider"`
	LogID         string   `json:"logId"`
	Destination   string   `json:"destination"`
	FieldSet      []string `json:"fieldSet"`
	Objects       int      `json:"objects"`
	ObjectsSHA256 string   `json:"objectsSha256"`
	RecordsRead   uint64   `json:"recordsRead"`
	SkipData      uint64   `json:"skipData"`
	// AccountIDs and VPCIDs are the distinct account-id and vpc-id values of the
	// records of files that name the flow log (empty when the log has no such field). Nothing in the pod list
	// names its VPC, so the attestor cannot bind the two: policy compares these with
	// the cluster's own account and VPC.
	AccountIDs []string `json:"accountIds"`
	VPCIDs     []string `json:"vpcIds"`
	// Files lists every file read, in name order, with the digest of its bytes.
	Files []FileInfo `json:"files"`
	// UnidentifiedFiles are files in the directory whose names carry no flow log id.
	// They are listed with their digest and never read: nothing is signed from them.
	UnidentifiedFiles []UnreadFile `json:"unidentifiedFiles"`
	// DuplicateObjects groups files whose names match as one S3 object (a second
	// download named "... (1).log.gz", or a decompressed copy). A name match is not
	// proof of a copy, so each group says whether the bytes are identical. Every file
	// is read and counted; the group is the observation, so a verifier can see why a
	// count may be doubled.
	DuplicateObjects []DuplicateGroup `json:"duplicateObjects"`
}

// PodSnapshot identifies the pod list the operator supplied. The attestor hashes
// the bytes and reads nothing else from them.
type PodSnapshot struct {
	SHA256 string `json:"sha256"`
	// TakenAt is the operator's assertion: the pod list carries no read time, and
	// a file time is not one.
	TakenAt       string `json:"takenAt"`
	TakenAtSource string `json:"takenAtSource"`
	// ClusterVPCIDs is the one VPC the operator says the cluster runs in, checked
	// against the vpc-id of every record of the log (a record of another VPC fails
	// the run). The pod list names no network, so it is an assertion.
	ClusterVPCIDs       []string `json:"clusterVpcIds"`
	ClusterVPCIDsSource string   `json:"clusterVpcIdsSource"`
}

// Row is one raw flow log aggregate. Flows counts flow log records, not
// connections. Direction, Service and TrafficPath are the log's values, verbatim
// ("" when the log has no such field). InstanceID and InterfaceID name the
// capturing interface; InstanceID is empty for a requester-managed interface
// such as a NAT gateway.
type Row struct {
	InstanceID  string `json:"instanceId"`
	InterfaceID string `json:"interfaceId"`
	Direction   string `json:"direction"`
	Src         string `json:"src"`
	Dst         string `json:"dst"`
	Port        uint16 `json:"port"`
	Protocol    string `json:"protocol"`
	Service     string `json:"service,omitempty"`
	TrafficPath string `json:"trafficPath,omitempty"`
	Flows       uint64 `json:"flows"`
	Packets     uint64 `json:"packets"`
	Bytes       uint64 `json:"bytes"`
	Rejected    uint64 `json:"rejected"`
	FirstSeen   string `json:"firstSeen"`
	LastSeen    string `json:"lastSeen"`
}

// Unattributed buckets every record read that was not made a row: each record
// lands in exactly one bucket, and Counted plus the rest equals Source.RecordsRead.
type Unattributed struct {
	Counted           uint64 `json:"counted"`
	OutsideWindow     uint64 `json:"outsideWindow"`
	SkipData          uint64 `json:"skipData"`
	NoData            uint64 `json:"noData"`
	NoPacketAddresses uint64 `json:"noPacketAddresses"`
}

// Coverage is which slices of the window have a record of any status starting in
// them (slices are the longest aggregation interval, 600s). It says what was read,
// not whether that is enough.
type Coverage struct {
	SliceSeconds      int      `json:"sliceSeconds"`
	Slices            int      `json:"slices"`
	SlicesWithRecords int      `json:"slicesWithRecords"`
	EmptySlices       []string `json:"emptySlices"`
}

// Observed holds raw counts and facts a policy can weigh. None is a verdict.
type Observed struct {
	Coverage Coverage `json:"coverage"`
	// RecordsWithoutVPCID: NODATA and SKIPDATA records that carry no vpc-id. They
	// count toward coverage but cannot be tied to the cluster's VPC.
	RecordsWithoutVPCID         uint64 `json:"recordsWithoutVpcId"`
	SkipDataInWindow            uint64 `json:"skipDataInWindow"`
	WindowEndsInsideDeliveryLag bool   `json:"windowEndsInsideDeliveryLag"`
	PodSnapshotBeforeWindowEnd  bool   `json:"podSnapshotBeforeWindowEnd"`
}

// Total is the number of records the buckets account for.
func (u Unattributed) Total() uint64 {
	return u.Counted + u.OutsideWindow + u.SkipData + u.NoData + u.NoPacketAddresses
}

// BlindSpot names something this attestation cannot tell. The id is fixed and
// the text is fixed per id, so a policy can key on the id.
type BlindSpot struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

// Result is the predicate body.
type Result struct {
	Window        Window       `json:"window"`
	Source        SourceInfo   `json:"source"`
	AddressFields []string     `json:"addressFields"`
	PodSnapshot   PodSnapshot  `json:"podSnapshot"`
	Rows          []Row        `json:"rows"`
	Unattributed  Unattributed `json:"unattributed"`
	Observed      Observed     `json:"observed"`
	BlindSpots    []BlindSpot  `json:"blindSpots"`
}

// Attestor reads a flow log and signs its raw rows with the digest of a pod snapshot.
type Attestor struct {
	Result

	flowLogDir    string
	flowLogID     string
	podsFile      string
	podsTakenAt   time.Time
	clusterVPCs   []string
	window        time.Duration
	windowEnd     time.Time
	explicitStart time.Time
	deliveryLag   time.Duration
	now           func() time.Time
}

func init() { //nolint:funlen // registration requires many options
	attestation.RegisterAttestation(Name, Type, RunType,
		func() attestation.Attestor { return New() },
		registry.StringConfigOption("flow-log-dir", "Directory of downloaded flow log files (plain-text delivery, .log or .log.gz)", "",
			func(a attestation.Attestor, v string) (attestation.Attestor, error) {
				return set(a, WithFlowLogDir(v))
			}),
		registry.StringConfigOption("flow-log-id", "Flow log id to read (fl-...); required when the directory holds more than one flow log", "",
			func(a attestation.Attestor, v string) (attestation.Attestor, error) {
				return set(a, WithFlowLogID(v))
			}),
		registry.StringConfigOption("pods-file", "The pod list (kubectl get pods --all-namespaces -o json) that policy will join against; hashed, never read", "",
			func(a attestation.Attestor, v string) (attestation.Attestor, error) {
				return set(a, WithPodsFile(v))
			}),
		registry.StringConfigOption("pods-taken-at", "When the pod list was read, RFC 3339 (required: the list carries no read time and a file time is not one)", "",
			func(a attestation.Attestor, v string) (attestation.Attestor, error) {
				if v == "" {
					return a, nil
				}
				t, err := time.Parse(time.RFC3339, v)
				if err != nil {
					return a, fmt.Errorf("pods-taken-at: %w", err)
				}
				return set(a, WithPodsTakenAt(t))
			}),
		registry.StringConfigOption("cluster-vpc-id", "The one VPC id the cluster of the pod list runs in (required: the operator's assertion of the cluster network, and every record of the flow log must carry it; two VPCs are not accepted)", "",
			func(a attestation.Attestor, v string) (attestation.Attestor, error) {
				v = strings.TrimSpace(v)
				if strings.ContainsAny(v, ", \t") {
					return a, fmt.Errorf("cluster-vpc-id %q: exactly one VPC id is accepted", v)
				}
				if v == "" {
					return a, nil
				}
				return set(a, WithClusterVPCIDs(v))
			}),
		registry.DurationConfigOption("window", "How much traffic the attestation covers", DefaultWindow,
			func(a attestation.Attestor, v time.Duration) (attestation.Attestor, error) {
				return set(a, WithWindowLength(v))
			}),
		registry.StringConfigOption("window-end", "End of the window, RFC 3339 (default: now minus delivery-lag)", "",
			func(a attestation.Attestor, v string) (attestation.Attestor, error) {
				if v == "" {
					return a, nil
				}
				t, err := time.Parse(time.RFC3339, v)
				if err != nil {
					return a, fmt.Errorf("window-end: %w", err)
				}
				return set(a, WithWindowEnd(t))
			}),
		registry.DurationConfigOption("delivery-lag", "How long before now the window ends, so the log has finished writing", DefaultDeliveryLag,
			func(a attestation.Attestor, v time.Duration) (attestation.Attestor, error) {
				return set(a, WithDeliveryLag(v))
			}),
	)
	detection.Register(Name, detectorYAML)
}

func set(a attestation.Attestor, opt func(*Attestor)) (attestation.Attestor, error) {
	na, ok := a.(*Attestor)
	if !ok {
		return a, fmt.Errorf("invalid attestor type: %T", a)
	}
	opt(na)
	return na, nil
}

// New returns an Attestor with the defaults.
func New() *Attestor {
	return &Attestor{window: DefaultWindow, deliveryLag: DefaultDeliveryLag, now: time.Now}
}

func WithFlowLogDir(d string) func(*Attestor)     { return func(a *Attestor) { a.flowLogDir = d } }
func WithFlowLogID(id string) func(*Attestor)     { return func(a *Attestor) { a.flowLogID = id } }
func WithPodsFile(p string) func(*Attestor)       { return func(a *Attestor) { a.podsFile = p } }
func WithPodsTakenAt(t time.Time) func(*Attestor) { return func(a *Attestor) { a.podsTakenAt = t } }
func WithClusterVPCIDs(ids ...string) func(*Attestor) {
	return func(a *Attestor) { a.clusterVPCs = ids }
}
func WithWindowLength(d time.Duration) func(*Attestor) { return func(a *Attestor) { a.window = d } }
func WithWindowEnd(t time.Time) func(*Attestor)        { return func(a *Attestor) { a.windowEnd = t } }
func WithDeliveryLag(d time.Duration) func(*Attestor)  { return func(a *Attestor) { a.deliveryLag = d } }

// WithWindow fixes both ends of the window.
func WithWindow(start, end time.Time) func(*Attestor) {
	return func(a *Attestor) { a.explicitStart, a.windowEnd = start, end }
}

func (a *Attestor) Name() string                 { return Name }
func (a *Attestor) Type() string                 { return Type }
func (a *Attestor) RunType() attestation.RunType { return RunType }
func (a *Attestor) Schema() *jsonschema.Schema   { return jsonschema.Reflect(a) }

// fixedBlindSpots are what reading a cloud flow log against a pod snapshot
// cannot see, on every attestation, as fixed text.
var fixedBlindSpots = []BlindSpot{
	{"pod-attribution-in-policy", "No row names a pod, workload or owner. A policy joins rows to pods using the pod snapshot whose digest is in podSnapshot.sha256, and owns the staleness of that join: a pod that ended before the snapshot, or an address a different instance later acquired, is not visible here."},
	{"direction-not-classified", "A row is packets one interface logged with the log's own direction. A reply to a connection a peer opened looks the same as a request; nothing here says who opened a connection."},
	{"peer-not-classified", "A destination is an address. Whether it is a workload, an AWS service, or the internet is not decided; read service and trafficPath as the log gave them."},
	{"intra-node-traffic", "Traffic between pods on one node that stays on the host and bypasses a logged network interface is not in a VPC flow log. Whether a given pair's traffic reaches a logged interface depends on the cluster's networking (for example Security Groups for Pods), which is not read."},
	{"aws-service-traffic-not-logged", "VPC flow logs record no traffic to the Amazon-provided DNS resolver or the EC2 instance metadata service, so neither an empty window nor a loss counter shows it."},
	{"flow-log-resource-scope-unknown", "The log files do not say which network interfaces, subnets or VPC the flow log is attached to. A log of one subnet can have records in every slice and none from the pods of another subnet. A policy that needs the whole cluster must check the flow log's resource for source.logId."},
	{"source-nat", "Traffic source-NATed before the capture point carries the NAT address, not the pod's."},
	{"flow-records-not-connections", "Flows are counted by flow log record, not by connection."},
	{"traffic-filter-unknown", "The log files do not say which traffic the flow log captures (ACCEPT, REJECT or ALL). A log that captures only one kind can have records in every slice and nothing missing by any count here. A policy that needs both must check the flow log's configured traffic type for source.logId."},
	{"pair-observed-at-capturing-interface", "A row is the source and destination address pair as the capturing interface saw it. A forwarder (an appliance that keeps the source address and rewrites the destination) makes the destination, and the port, the forwarder's choice and not the pod's."},
	{"source-address-unauthenticated", "A row carries the source address the packet's field held. A pod that can spoof a sibling's address on a shared interface is logged as the sibling."},
	{"duplicate-capture", "One packet can be logged at the node's interface and again at an appliance's (a NAT gateway, a proxy). Rows are per capturing interface and are not de-duplicated across them."},
	{"flow-log-files-unauthenticated", "The flow log files are whatever the operator's directory held. Their digests are signed (source.files), not their provenance: compare them with the manifest of a trusted download."},
	{"snapshot-unread", "The pod snapshot is hashed and never parsed. Its time and the cluster's VPC are the operator's assertions (podSnapshot.takenAt, podSnapshot.clusterVpcIds); the account ids the log carries are in source.accountIds."},
}

// blindSpots adds to the fixed list what this log's field set leaves unknown.
func blindSpots(fieldSet []string) []BlindSpot {
	out := append([]BlindSpot{}, fixedBlindSpots...)
	has := func(f string) bool {
		for _, x := range fieldSet {
			if x == f {
				return true
			}
		}
		return false
	}
	if !has("instance-id") {
		out = append(out, BlindSpot{"nat-gateway-duplicates", "The log has no instance-id field, so a flow through a NAT gateway can be counted at the gateway's interface as well as the node's."})
	}
	if !has("traffic-path") {
		out = append(out, BlindSpot{"traffic-path-absent", "The log has no traffic-path field: whether a public address was reached through an internet gateway or a gateway VPC endpoint is not recorded."})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Attest reads the flow log and hashes the pod snapshot. A failure to read (no
// files, unreadable snapshot, ambiguous flow log choice) is an error and signs
// nothing; every other situation, including a window with no record, signs the
// counts and lets policy judge them. Relative input paths resolve against the
// attestation context's working directory.
func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	if a.flowLogDir == "" {
		return errors.New("network-flows: no flow log source: set --attestor-network-flows-flow-log-dir")
	}
	if a.podsFile == "" {
		return errors.New("network-flows: no pod snapshot: set --attestor-network-flows-pods-file")
	}
	// One reference time for the run, taken before any file is listed: the window
	// default and the delivery-lag flag both use it, so a slow read cannot change
	// what the files selected at the start are said to cover.
	now := a.now()
	win, err := a.resolveWindow(now)
	if err != nil {
		return err
	}
	if len(a.clusterVPCs) != 1 {
		return errors.New("network-flows: no cluster VPC: set --attestor-network-flows-cluster-vpc-id (the pod list names no network, so a pod list from one cluster could be read against the flow log of another VPC with the same private addresses)")
	}
	if a.podsTakenAt.IsZero() {
		return errors.New("network-flows: no pod snapshot time: set --attestor-network-flows-pods-taken-at (the pod list carries no read time and a file time is not one)")
	}
	base := ""
	if ctx != nil {
		base = ctx.WorkingDir()
	}
	resolve := func(p string) string {
		if filepath.IsAbs(p) || base == "" {
			return p
		}
		return filepath.Join(base, p)
	}
	sha, err := hashFile(resolve(a.podsFile))
	if err != nil {
		return fmt.Errorf("network-flows: pod snapshot: %w", err)
	}
	snap := PodSnapshot{SHA256: sha, TakenAt: a.podsTakenAt.UTC().Format(time.RFC3339Nano), TakenAtSource: "operator-flag",
		ClusterVPCIDs: append([]string{}, a.clusterVPCs...), ClusterVPCIDsSource: "operator-flag"}
	return a.analyze(awsDirSource{dir: resolve(a.flowLogDir), logID: a.flowLogID}, snap, a.podsTakenAt.UTC(), win, now)
}

// hashFile is the sha256 of the file's bytes, read once. The type is checked
// before the open, so a FIFO with no writer is refused instead of blocking, and
// again on the open descriptor.
func hashFile(path string) (string, error) {
	pre, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !pre.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	fh, err := os.Open(path) //nolint:gosec // operator-supplied path
	if err != nil {
		return "", err
	}
	defer func() { _ = fh.Close() }()
	st, err := fh.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", path)
	}
	h := sha256.New()
	if _, err := io.Copy(h, fh); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// resolveWindow fixes the window in whole seconds, the resolution of a flow log
// record's start. A requested boundary with a fraction is refused rather than
// rounded: formatting it would move the half-open boundary and change which
// records count.
func (a *Attestor) resolveWindow(now time.Time) (Window, error) {
	whole := func(name string, d time.Duration) error {
		if d%time.Second != 0 {
			return fmt.Errorf("network-flows: %s %s is not a whole number of seconds; flow log records start on whole seconds", name, d)
		}
		return nil
	}
	for name, t := range map[string]time.Time{"window-end": a.windowEnd, "window start": a.explicitStart} {
		if !t.IsZero() && t.Nanosecond() != 0 {
			return Window{}, fmt.Errorf("network-flows: %s %s has a fraction of a second; flow log records start on whole seconds", name, t.Format(time.RFC3339Nano))
		}
	}
	if err := whole("window", a.window); err != nil {
		return Window{}, err
	}
	if err := whole("delivery-lag", a.deliveryLag); err != nil {
		return Window{}, err
	}
	if a.window <= 0 {
		return Window{}, fmt.Errorf("network-flows: window %s must be positive", a.window)
	}
	if a.deliveryLag < 0 {
		return Window{}, fmt.Errorf("network-flows: delivery-lag %s must not be negative", a.deliveryLag)
	}
	end := a.windowEnd
	if end.IsZero() {
		end = now.UTC().Add(-a.deliveryLag).Truncate(time.Second)
	}
	start := a.explicitStart
	if start.IsZero() {
		start = end.Add(-a.window)
	}
	if !start.Before(end) {
		return Window{}, fmt.Errorf("network-flows: window start %s is not before its end %s", start.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339))
	}
	return Window{Start: start.UTC().Format(time.RFC3339), End: end.UTC().Format(time.RFC3339), DeliveryLagSeconds: int(a.deliveryLag / time.Second)}, nil
}

func (a *Attestor) analyze(src Source, snap PodSnapshot, taken time.Time, w Window, now time.Time) error {
	ws, err := time.Parse(time.RFC3339, w.Start)
	if err != nil {
		return fmt.Errorf("network-flows: window start: %w", err)
	}
	we, err := time.Parse(time.RFC3339, w.End)
	if err != nil {
		return fmt.Errorf("network-flows: window end: %w", err)
	}
	ag := newAggregator(ws.Unix(), we.Unix())
	rep, err := src.Records(func(r Record) error {
		// Every OK record must be of the VPC the operator says the cluster runs in: a
		// record of another VPC could carry the same private addresses as a pod.
		// A NODATA or SKIPDATA record counts toward coverage, so an explicit mismatch
		// fails for every status; a record with no vpc-id is counted and exposed.
		switch {
		case r.VPCID == "" && r.LogStatus == "OK":
			return errors.New("an OK record has no vpc-id: it cannot be tied to the cluster's VPC")
		case r.VPCID == "":
			ag.noVPC++
		case !slices.Contains(a.clusterVPCs, r.VPCID):
			return fmt.Errorf("a record is of VPC %q, not the cluster's %q: the flow log and the pod list are not of the same network", r.VPCID, a.clusterVPCs[0])
		}
		return ag.add(r)
	})
	if err != nil {
		return fmt.Errorf("network-flows: %w", err)
	}
	rows, err := ag.flowRows()
	if err != nil {
		return fmt.Errorf("network-flows: %w", err)
	}
	ready := now.UTC().Add(-a.deliveryLag)
	a.Result = Result{
		Window:        w,
		Source:        SourceInfo(rep),
		AddressFields: addressFields(rep.FieldSet),
		PodSnapshot:   snap,
		BlindSpots:    blindSpots(rep.FieldSet),
		Rows:          rows,
		Unattributed:  ag.un,
		Observed:      ag.observed(taken.Before(we), we.After(ready)),
	}
	return nil
}

// Subjects names the observation by log and window, with the digest of the rows,
// so two attestations of the same window and rows join and a changed row does not.
func (a *Attestor) Subjects() map[string]cryptoutil.DigestSet {
	if a.Source.Provider == "" {
		return nil
	}
	rows, err := json.Marshal(a.Rows)
	if err != nil {
		return nil
	}
	ds, err := cryptoutil.CalculateDigestSetFromBytes(rows, []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
	if err != nil {
		return nil
	}
	name := fmt.Sprintf("network-flows://%s/%s/%s/%s", a.Source.Provider, a.Source.LogID, a.Window.Start, a.Window.End)
	return map[string]cryptoutil.DigestSet{name: ds}
}

// addressFields are the packet address columns the log carries, which is what
// attribution read: none when the log has neither.
func addressFields(fieldSet []string) []string {
	out := []string{}
	for _, f := range []string{fieldPktSrcAddr, fieldPktDstAddr} {
		if slices.Contains(fieldSet, f) {
			out = append(out, f)
		}
	}
	return out
}
