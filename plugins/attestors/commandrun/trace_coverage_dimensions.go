// Copyright 2026 The Rookery Contributors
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

package commandrun

// Coverage dimensions (formal/vuln-verdict B38). coverage.complete is one bit
// for everything a trace can miss, so the network paths an eBPF trace never
// records (no accept or receive probe) made every eBPF trace incomplete, file
// reads included. A verdict drawn from the files a build read needs the files
// to be complete, not the network; a no-fetch claim needs the network; a
// claim that the products were made by the run (H10, Fresh) needs the
// products. Each gap kind names the dimensions it makes incomplete, with its
// reason, and a kind with no entry makes all of them incomplete.
const (
	// DimensionFiles: every open, read and write of a file, with the bytes
	// it held (materials and products).
	DimensionFiles = "files"
	// DimensionExec: every process the build ran, its program and its argv.
	DimensionExec = "exec"
	// DimensionNetwork: every way the build reached the network.
	DimensionNetwork = "network"
	// DimensionProducts: every product was written by the traced run and is
	// bound to the write that made it (formal/vuln-verdict H10, Fresh).
	DimensionProducts = "products"
)

// CoverageDimensionNames lists the dimensions in their fixed order.
func CoverageDimensionNames() []string {
	return []string{DimensionFiles, DimensionExec, DimensionNetwork, DimensionProducts}
}

// DimensionCoverage is one dimension of coverage.dimensions. Complete is true
// only when Gaps is empty and is always written. Gaps are the kinds of
// coverage.gaps that make this dimension incomplete.
type DimensionCoverage struct {
	Complete bool     `json:"complete"`
	Gaps     []string `json:"gaps,omitempty"`
}

// CoverageDimensions is coverage.dimensions. Absent (an older producer) means
// unknown: a consumer derives it from coverage.gaps with the same table, and
// a kind it does not know makes every dimension incomplete.
type CoverageDimensions struct {
	Files    DimensionCoverage `json:"files"`
	Exec     DimensionCoverage `json:"exec"`
	Network  DimensionCoverage `json:"network"`
	Products DimensionCoverage `json:"products"`
}

type gapDimensionEntry struct {
	dims []string
	why  string
}

var (
	dimsFiles    = []string{DimensionFiles}
	dimsExec     = []string{DimensionExec}
	dimsNetwork  = []string{DimensionNetwork}
	dimsProducts = []string{DimensionProducts}
	dimsAll      = []string{DimensionFiles, DimensionExec, DimensionNetwork, DimensionProducts}
)

// gapDimensionTable states, for every gap kind this package emits, the
// dimensions it makes incomplete. A lost event whose type the tracer does not
// know (a missed probe hit, a ring-buffer drop, an event userspace discarded,
// a process outside the known tree) may have been an open, an exec or a
// connect, so it makes all four incomplete. formal/vuln-verdict
// GapKinds.lean holds the same table.
var gapDimensionTable = map[string]gapDimensionEntry{
	GapTracerUnknown: {dimsAll, "no coverage model for the tracer"},

	GapFanotifyDisabled:            {dimsFiles, "file digests are hashed from the path, not at the open"},
	GapFanotifyUnavailable:         {dimsFiles, "file digests are hashed from the path, not at the open"},
	GapFanotifyStateUnknown:        {dimsFiles, "no record of whether open-time hashing ran"},
	GapFanotifyEventsLost:          {[]string{DimensionFiles, DimensionProducts}, "fanotify open and close-write events were lost"},
	GapFanotifyRewriteWindow:       {dimsFiles, "a read of a rewritten file may not have been delivered"},
	GapFanotifyReaderFailed:        {dimsFiles, "opens after the reader failed were not observed"},
	GapFanotifyKernelDenied:        {dimsFiles, "an open was denied by the kernel, so the build read differently"},
	GapFanotifyPgidLeaderUnbound:   {dimsFiles, "file events from the build's group could not be tied to the build"},
	GapFanotifyLineageUndecided:    {[]string{DimensionFiles, DimensionProducts}, "file events not tied to the build's lineage or ruled out of it"},
	GapFanotifyPreStart:            {dimsFiles, "file events before the build was known were not attributed"},
	GapFanotifyClosersUnattributed: {dimsProducts, "close-writes not shown to be the build's: products without a digest"},
	GapOpensUnhashed:               {dimsFiles, "an open was recorded without the bytes it read"},
	GapWritersUnproven:             {dimsFiles, "reads of build-created files not shown free of outside writers"},
	GapOpensUnrecorded:             {dimsFiles, "the build opened files the tracer did not record"},
	GapOpensUnwitnessed:            {dimsFiles, "no witness counted opens outside the hooked open syscalls"},
	GapFilesInherited:              {dimsFiles, "reads through an inherited descriptor make no open"},
	GapFilesReceived:               {dimsFiles, "reads through a received descriptor make no open"},
	GapMemoryCrossProcess:          {[]string{DimensionFiles, DimensionProducts}, "another process's memory was read or written with no open: a write to its shared file mapping changes a file no write recorded"},
	GapPathNameRace:                {dimsFiles, "a recorded path named other bytes than the kernel opened"},
	GapPathNameUnproven:            {dimsFiles, "a file name could not be proven to be the kernel's"},
	GapPathResolvedAtEntry:         {dimsFiles, "a mutation name was resolved before the kernel's lookup"},
	GapWriteHooksMissing:           {dimsProducts, "writes were judged by name, not by the file written"},
	GapClockSteppedBack:            {dimsProducts, "products decided by mtime may be missing"},
	GapProductsUnproven:            {dimsProducts, "products admitted on their times alone"},
	GapProductsUnverified:          {dimsProducts, "products not bound to a write by identity"},
	GapProductsBirthBound:          {dimsProducts, "products bound by birth time on a filesystem without generations"},
	GapProductsOutsiderUnguarded:   {dimsProducts, "products bound by inode identity alone: an outside writer is not excluded"},
	GapProductsDropped:             {dimsProducts, "files opened for write and changed in the trace were left out of the products"},
	GapFileReadsUnobserved:         {dimsFiles, "file reads were not proven delivered"},
	GapFileReadsScoped:             {dimsFiles, "file reads are observed only under a scope"},
	GapFileReadsUnproven:           {dimsFiles, "file-read reports whose ownership was not proven"},
	GapFileReadsLost:               {dimsFiles, "file-read reports the channel dropped, measured by in-band heartbeats"},
	GapFileReadsRateExceeded:       {dimsFiles, "file-read reports from a process past the rate the channel keeps"},
	// Every missed probe the kernel named is an open-family syscall's
	// (openProbeMissesOnly): the probe's name says what was lost.
	GapOpenProbeMissed: {dimsFiles, "open-syscall return probes the kernel did not run: opens were lost, nothing else"},

	// io_uring reads, writes and connects all bypass the syscall hooks.
	GapIOUringUntraced: {[]string{DimensionFiles, DimensionNetwork, DimensionProducts}, "io_uring file and socket I/O is not recorded"},

	// A creation or truncation the tracer could not prove is a write it may
	// have missed: the read itself is recorded and hashed through the
	// descriptor, so only the products are in question.
	GapOpenModeUnproven: {dimsProducts, "a read-only openat2's creation or truncation is unproven"},

	GapExecCmdlinesUnread:     {dimsExec, "an exec's argv was not delivered"},
	GapExecCmdlinesTruncated:  {dimsExec, "an exec's argv was truncated"},
	GapExecSuccessUnconfirmed: {dimsExec, "an exec's success is not confirmed"},
	// An exec'd image is a file the build read: its bytes and its process.
	GapExecDigestUnbound: {[]string{DimensionFiles, DimensionExec}, "an exec'd image's digest is not bound to the file executed"},
	GapImagesUnhashed:    {[]string{DimensionFiles, DimensionExec}, "exec'd images with no digest"},
	GapExecsUndigested:   {[]string{DimensionFiles, DimensionExec}, "in-tree execs without an image digest"},

	GapNetworkPathsUnobserved:   {dimsNetwork, "network paths the trace does not record every occurrence of"},
	GapNetworkUnobserved:        {dimsNetwork, "the network report channel was not proven to deliver"},
	GapNetworkInetUnobserved:    {dimsNetwork, "Endpoint Security has no inet connection event"},
	GapXPCServicesUnobserved:    {dimsNetwork, "work handed to a listed Apple XPC service is outside the trace"},
	GapXPCServicesUnlisted:      {[]string{DimensionFiles, DimensionNetwork}, "work handed to an unlisted XPC service is outside the trace"},
	GapUnixPeersUnobserved:      {dimsAll, "the peer of a unix-socket connect is outside the trace"},
	GapDescendantsOutlived:      {dimsAll, "processes outlived the command"},
	GapNetworkHostsUnobservable: {dimsNetwork, "network endpoints carry ports only"},
	GapNetworkReportsUnproven:   {dimsNetwork, "network reports whose ownership was not decided"},

	// Lost events of unknown type, and processes outside the known tree: what
	// was lost may have been an open, an exec or a connect.
	GapEventsDropped:          {dimsAll, "ring-buffer events of any type were dropped"},
	GapEventsRejected:         {dimsAll, "events of any type were discarded by userspace"},
	GapProbeEventsMissed:      {dimsAll, "probe hits of any probe never ran the tracer's program"},
	GapProbeMissesUnmeasured:  {dimsAll, "probes whose missed count could not be read"},
	GapSyscallsUntraced:       {dimsAll, "the ptrace handler set does not record every file, exec and network syscall"},
	GapSyscallStopsLost:       {dimsAll, "syscall stops of any type could not be read"},
	GapDescendantsUnconfirmed: {dimsAll, "a surviving descendant may act after the trace"},
	GapDiagnosticsMissing:     {dimsAll, "no diagnostics to derive coverage from"},
	GapProcessesUnproven:      {dimsAll, "processes whose facts vanished: their activity is unattributed"},
	GapUnprovenExecsOmitted:   {dimsAll, "omitted processes' activity is not in the trace"},
	GapAncestryUnresolved:     {dimsAll, "processes not placed in the tree: their activity is unattributed"},
	GapDescendantsUnobserved:  {dimsAll, "descendants that produced no report"},
	GapProcessesReparented:    {dimsAll, "reparented processes' activity is unattributed"},
	GapProcessesGroupOnly:     {dimsAll, "processes whose descent was not proven"},
	GapReportsUnattributed:    {dimsAll, "reports of any type dropped for unproven ownership"},
	GapReportsUnreadable:      {dimsAll, "reports of any type could not be read"},
	GapPIDReuse:               {dimsAll, "a reused pid may have mixed two processes' events"},
	GapReportsCoalesced:       {dimsAll, "folded reports lose processes of any activity"},
	GapForkReportsUnmatched:   {dimsAll, "children that left no other trace"},

	// The cache patterns removed every traced write: nothing is signed (#15864).
	GapProductsExcludedByCachePattern: {dimsProducts, "the cache patterns removed every traced write: the run signs no product"},
}

// gapKindDimensions returns the dimensions kind makes incomplete: every one
// for a kind the table does not name.
func gapKindDimensions(kind string) []string {
	if e, ok := gapDimensionTable[kind]; ok {
		return e.dims
	}
	return dimsAll
}

// coverageDimensions splits gaps by dimension, in the order they were added.
func coverageDimensions(gaps []TraceGap) *CoverageDimensions {
	d := &CoverageDimensions{}
	by := map[string]*DimensionCoverage{DimensionFiles: &d.Files, DimensionExec: &d.Exec, DimensionNetwork: &d.Network, DimensionProducts: &d.Products}
	for _, g := range gaps {
		for _, dim := range gapKindDimensions(g.Kind) {
			by[dim].Gaps = append(by[dim].Gaps, g.Kind)
		}
	}
	for _, dc := range by {
		dc.Complete = len(dc.Gaps) == 0
	}
	return d
}
