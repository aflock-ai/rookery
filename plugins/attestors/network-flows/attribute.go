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
	"errors"
	"sort"
	"strconv"
	"time"
)

// maxRows bounds the signed row list. A window with more distinct rows than this
// is refused, not trimmed: a trimmed list is a list that hides traffic.
const maxRows = 200000

// rowKey is the exact identity of a row: what one capturing interface logged for
// one source, destination, port and protocol, with the log's own direction,
// service and traffic-path values. Records that differ in any of them never merge.
type rowKey struct {
	instance, iface string
	direction       string
	src, dst        string
	port            uint16
	protocol        string
	service         string
	trafficPath     string
}

type rowAgg struct {
	flows, packets, bytes, rejected uint64
	first, last                     int64
}

// aggregator folds records into raw rows. It holds no pod, owner or peer
// classification: a row is what a capturing interface logged, and the join to pods
// is policy's, against the snapshot whose digest the predicate carries
// (docs/design/planned/network-flows-fail-closed.md).
type aggregator struct {
	ws, we int64
	rows   map[rowKey]*rowAgg
	un     Unattributed
	// skipInWindow counts SKIPDATA records whose interval overlaps the window.
	skipInWindow uint64
	// noVPC counts NODATA and SKIPDATA records with no vpc-id.
	noVPC uint64
	// buckets holds the aggregation-sized slices of the window (by index) that
	// have a record of any status starting in them: a slice with none is a gap.
	buckets  map[int64]bool
	overflow bool
}

func newAggregator(ws, we int64) *aggregator {
	return &aggregator{ws: ws, we: we, rows: map[rowKey]*rowAgg{}, buckets: map[int64]bool{}}
}

// add reads one record into exactly one bucket or one row. It fails when the record
// would be the row past maxRows, before the map grows further.
func (a *aggregator) add(r Record) error {
	inWin := r.Start >= a.ws && r.Start < a.we
	if inWin {
		a.buckets[(r.Start-a.ws)/aggregation] = true
	}
	if r.LogStatus == statusSkipData && max(r.End, r.Start) >= a.ws && r.Start < a.we {
		a.skipInWindow++
	}
	switch {
	case !inWin:
		// A record counts when it started inside the window; an interval that
		// crosses the end is counted by its start.
		a.un.OutsideWindow++
		return nil
	case r.LogStatus == statusSkipData:
		a.un.SkipData++
		return nil
	case r.LogStatus != "OK":
		a.un.NoData++
		return nil
	case !r.PacketLevel || !r.Src.IsValid() || !r.Dst.IsValid():
		// No packet-level addresses ("-" or absent fields): the record names no
		// source or destination and is not a row.
		a.un.NoPacketAddresses++
		return nil
	}
	k := rowKey{instance: r.InstanceID, iface: r.InterfaceID, direction: r.Direction, src: r.Src.String(), dst: r.Dst.String(),
		port: r.DstPort, protocol: protoName(r.Protocol), service: r.DstService, trafficPath: r.TrafficPath}
	d := a.rows[k]
	if d == nil {
		if len(a.rows) >= maxRows {
			return errors.New("more distinct rows than the signed list can hold; narrow the window")
		}
		d = &rowAgg{first: r.Start}
		a.rows[k] = d
	}
	a.un.Counted++
	d.flows++
	d.packets, a.overflow = addU64(d.packets, r.Packets, a.overflow)
	d.bytes, a.overflow = addU64(d.bytes, r.Bytes, a.overflow)
	if r.Action == "REJECT" {
		d.rejected++
	}
	d.first = min(d.first, r.Start)
	d.last = max(d.last, r.End)
	return nil
}

// addU64 adds, and reports a wrap in the flag: a total that wraps is never signed.
func addU64(x, y uint64, flag bool) (uint64, bool) {
	return x + y, flag || x+y < x
}

func protoName(p uint8) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	case 58:
		return "icmpv6"
	}
	return "ip-" + strconv.Itoa(int(p))
}

func stamp(unix int64) string {
	return time.Unix(unix, 0).UTC().Format(time.RFC3339)
}

// aggregation is the longest flow log aggregation interval (600s). A log that
// covers the window has a record starting within one interval of each end.
const aggregation = 600

// coverage lists the aggregation-sized slices of the window with no record of any
// status starting in them. Having some records says nothing about the rest.
func (a *aggregator) coverage() Coverage {
	c := Coverage{SliceSeconds: aggregation, EmptySlices: []string{}}
	for i := int64(0); i*aggregation < a.we-a.ws; i++ {
		c.Slices++
		if a.buckets[i] {
			c.SlicesWithRecords++
		} else {
			c.EmptySlices = append(c.EmptySlices, stamp(a.ws+i*aggregation))
		}
	}
	return c
}

// observed turns the counters into signed facts. It judges nothing.
func (a *aggregator) observed(snapshotBeforeEnd, endInsideLag bool) Observed {
	return Observed{
		Coverage:                    a.coverage(),
		RecordsWithoutVPCID:         a.noVPC,
		SkipDataInWindow:            a.skipInWindow,
		WindowEndsInsideDeliveryLag: endInsideLag,
		PodSnapshotBeforeWindowEnd:  snapshotBeforeEnd,
	}
}

// flowRows renders every row in a total order: the list is hashed into the
// subject digest, so a tie must never fall to map order.
func (a *aggregator) flowRows() ([]Row, error) {
	if a.overflow {
		return nil, errors.New("a packet or byte total does not fit in 64 bits; refusing to sign a wrapped number")
	}
	out := make([]Row, 0, len(a.rows))
	for k, d := range a.rows {
		out = append(out, Row{InstanceID: k.instance, InterfaceID: k.iface, Direction: k.direction, Src: k.src, Dst: k.dst,
			Port: k.port, Protocol: k.protocol, Service: k.service, TrafficPath: k.trafficPath,
			Flows: d.flows, Packets: d.packets, Bytes: d.bytes, Rejected: d.rejected, FirstSeen: stamp(d.first), LastSeen: stamp(d.last)})
	}
	sort.Slice(out, func(i, j int) bool { return rowLess(out[i], out[j]) })
	return out, nil
}

func rowLess(x, y Row) bool {
	switch {
	case x.InstanceID != y.InstanceID:
		return x.InstanceID < y.InstanceID
	case x.InterfaceID != y.InterfaceID:
		return x.InterfaceID < y.InterfaceID
	case x.Direction != y.Direction:
		return x.Direction < y.Direction
	case x.Src != y.Src:
		return x.Src < y.Src
	case x.Dst != y.Dst:
		return x.Dst < y.Dst
	case x.Port != y.Port:
		return x.Port < y.Port
	case x.Protocol != y.Protocol:
		return x.Protocol < y.Protocol
	case x.Service != y.Service:
		return x.Service < y.Service
	}
	return x.TrafficPath < y.TrafficPath
}
