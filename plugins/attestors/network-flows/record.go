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

import "net/netip"

// Flow log values the reader compares against.
const (
	statusSkipData = "SKIPDATA"
	dirEgress      = "egress"
	dirIngress     = "ingress"
)

// Record is one flow log record in the shape every source normalizes to. Src and
// Dst are the packet-level addresses (AWS pkt-srcaddr and pkt-dstaddr), never the
// address of the interface that captured the flow. No workload identity is
// carried: pod attribution happens in policy evaluation, not here.
type Record struct {
	Start, End int64 // unix seconds
	Src, Dst   netip.Addr
	SrcPort    uint16
	DstPort    uint16
	Protocol   uint8
	Packets    uint64
	Bytes      uint64
	Action     string // ACCEPT or REJECT
	LogStatus  string // OK, NODATA or SKIPDATA
	// Direction is the flow-direction field, relative to the capturing interface,
	// verbatim: "egress", "ingress" or "-".
	Direction string
	// InstanceID is the instance-id of the capturing interface, empty when the log
	// has no such field or the record says "-".
	InstanceID string
	// InterfaceID is the interface-id of the capturing interface, empty when the log
	// has no such field or the record says "-".
	InterfaceID string
	// DstService is pkt-dst-aws-service ("S3"), empty when absent.
	DstService string
	// TrafficPath is traffic-path as the log spells it ("8", or "-" when the
	// record has none), empty when the log has no such field. It is carried
	// verbatim: slice 1 does not interpret it.
	TrafficPath string
	// AccountID and VPCID are the log's account-id and vpc-id values, empty when the log
	// has no such field or the record says "-".
	AccountID, VPCID string
	// PacketLevel is false when the log lacks pkt-srcaddr, pkt-dstaddr or
	// flow-direction: Src and Dst are not set and the record cannot be paired, so
	// it cannot be attributed to a pod.
	PacketLevel bool
}

// SourceReport is what a source observed while producing its records.
type SourceReport struct {
	Provider      string
	LogID         string
	Destination   string
	FieldSet      []string
	Objects       int
	ObjectsSHA256 string
	RecordsRead   uint64
	SkipData      uint64
	AccountIDs    []string
	VPCIDs        []string
	Files         []FileInfo
	// UnidentifiedFiles are files that name no flow log id: listed, never read.
	UnidentifiedFiles []UnreadFile
	// DuplicateObjects groups files whose names match as one S3 object.
	DuplicateObjects []DuplicateGroup
}

// DuplicateGroup is files whose names match as one S3 object once the delivery
// and decompression extensions and a browser's " (N)" are dropped. A name match is
// not proof of a copy: IdenticalBytes says whether every file has the same sha256.
type DuplicateGroup struct {
	Names          []string `json:"names"`
	IdenticalBytes bool     `json:"identicalBytes"`
}

// UnreadFile is a file that was listed and not read: its name and digest only.
type UnreadFile struct {
	Name string `json:"name"`
	// SHA256 is absent when the file could not be read; Unreadable then says so.
	SHA256     string `json:"sha256,omitempty"`
	Unreadable bool   `json:"unreadable,omitempty"`
}

// FileInfo is one file read: its name under the directory, the digest of its
// bytes, the flow log id its name carries (empty when none) and its record count.
type FileInfo struct {
	Name    string `json:"name"`
	SHA256  string `json:"sha256"`
	LogID   string `json:"logId"`
	Records uint64 `json:"records"`
}

// Source yields normalized records. Records streams them (a flow log is hundreds
// of megabytes an hour), and the report is complete only after it returns.
type Source interface {
	Records(emit func(Record) error) (SourceReport, error)
}
