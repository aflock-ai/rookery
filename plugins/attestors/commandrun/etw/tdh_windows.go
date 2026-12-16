//go:build windows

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

package etw

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	tdh                  = windows.NewLazySystemDLL("tdh.dll")
	procTdhGetProperty   = tdh.NewProc("TdhGetProperty")
	procTdhGetPropertySz = tdh.NewProc("TdhGetPropertySize")
)

// propertyDataDescriptor is PROPERTY_DATA_DESCRIPTOR, 16 bytes.
type propertyDataDescriptor struct {
	PropertyName uint64 // pointer to a NUL-terminated UTF-16 name
	ArrayIndex   uint32
	Reserved     uint32
}

// tdhProps reads an event's properties by name with TdhGetProperty: the
// provider's own schema says where each one is, so no byte layout lives here
// (design: Decided, "Properties are read by name"). A lookup that fails is a
// property that is not there, which Decode turns into a counted gap.
type tdhProps struct {
	rec *eventRecord
}

func (t *tdhProps) raw(name string) ([]byte, bool) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, false
	}
	// The descriptor holds the name as an integer, which keeps nothing alive.
	defer runtime.KeepAlive(n)
	d := propertyDataDescriptor{PropertyName: uint64(uintptr(unsafe.Pointer(n))), ArrayIndex: 0xFFFFFFFF}
	var size uint32
	r, _, _ := procTdhGetPropertySz.Call(uintptr(unsafe.Pointer(t.rec)), 0, 0, 1, uintptr(unsafe.Pointer(&d)), uintptr(unsafe.Pointer(&size)))
	if r != 0 {
		return nil, false
	}
	if size == 0 {
		return []byte{}, true
	}
	buf := make([]byte, size)
	r, _, _ = procTdhGetProperty.Call(uintptr(unsafe.Pointer(t.rec)), 0, 0, 1, uintptr(unsafe.Pointer(&d)), uintptr(size), uintptr(unsafe.Pointer(&buf[0])))
	if r != 0 {
		return nil, false
	}
	return buf, true
}

func (t *tdhProps) U32(n string) (uint32, bool) {
	b, ok := t.raw(n)
	if !ok {
		return 0, false
	}
	return MapProps{n: b}.U32(n)
}

func (t *tdhProps) U64(n string) (uint64, bool) {
	b, ok := t.raw(n)
	if !ok {
		return 0, false
	}
	// A Pointer property is 8 bytes on this (64-bit only) build.
	return MapProps{n: b}.U64(n)
}

func (t *tdhProps) WStr(n string) (string, bool) {
	b, ok := t.raw(n)
	if !ok {
		return "", false
	}
	return MapProps{n: b}.WStr(n)
}

func (t *tdhProps) AStr(n string) (string, bool) {
	b, ok := t.raw(n)
	if !ok {
		return "", false
	}
	return MapProps{n: b}.AStr(n)
}

// Dump returns every property named in names that the event has, as raw
// bytes, for recording fixtures from a real host.
func (r rawEvent) Dump(names []string) MapProps {
	rec := (*eventRecord)(unsafe.Pointer(&r.buf[0]))
	n := int(unsafe.Sizeof(*rec))
	rec.ExtendedData, rec.ExtendedDataCount = nil, 0
	rec.UserData = nil
	if rec.UserDataLength > 0 {
		rec.UserData = unsafe.Pointer(&r.buf[n])
	}
	t := &tdhProps{rec: rec}
	out := MapProps{}
	for _, name := range names {
		if b, ok := t.raw(name); ok {
			out[name] = b
		}
	}
	return out
}

// Header is the event's header, without decoding its properties.
func (r rawEvent) Header() Header {
	rec := (*eventRecord)(unsafe.Pointer(&r.buf[0]))
	return Header{Provider: guidString(rec.ProviderID), ID: rec.ID, Opcode: rec.Opcode, Version: rec.Version,
		PID: rec.ProcessID, TID: rec.ThreadID, Time: uint64(rec.TimeStamp)}
}
