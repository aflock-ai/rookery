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

//go:build linux

package ebpf

import (
	"bytes"
	"errors"
	"fmt"
	"sort"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/rlimit"
)

// KernelLacks probes the running kernel for every map type and program type
// the embedded object uses, and names the ones it does not support, as
// "map <name> (<type>)" or "program <name> (<type>)". A kernel without BPF
// task storage (RHEL 8's 4.18; task storage is Linux 5.11) fails the load
// with a bare "map create: invalid argument"; this says which feature is
// missing (#15560).
//
// Only a conclusive "not supported" is reported missing. Any other probe
// error (no CAP_BPF, a memlock limit) says nothing about the kernel and is
// returned as err, so a caller cannot mistake a privilege gap for a kernel
// that lacks the feature.
func KernelLacks() (missing []string, err error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObjBytes))
	if err != nil {
		return nil, fmt.Errorf("load BPF spec: %w", err)
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}
	return kernelLacks(spec, features.HaveMapType, features.HaveProgramType)
}

func kernelLacks(spec *ebpf.CollectionSpec, haveMap func(ebpf.MapType) error, haveProg func(ebpf.ProgramType) error) ([]string, error) {
	var missing []string
	var inconclusive []error
	judge := func(kind, name, typ string, err error) {
		switch {
		case err == nil:
		case errors.Is(err, ebpf.ErrNotSupported):
			missing = append(missing, fmt.Sprintf("%s %s (%s)", kind, name, typ))
		default:
			inconclusive = append(inconclusive, fmt.Errorf("probe %s %s (%s): %w", kind, name, typ, err))
		}
	}
	for _, name := range sortedKeys(spec.Maps) {
		m := spec.Maps[name]
		judge("map", name, m.Type.String(), haveMap(m.Type))
	}
	for _, name := range sortedKeys(spec.Programs) {
		p := spec.Programs[name]
		judge("program", name, p.Type.String(), haveProg(p.Type))
	}
	return missing, errors.Join(inconclusive...)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
