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

package nix

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStorePathOfAcceptsExactlyOneStoreObject(t *testing.T) {
	const store = "/nix/store"
	hash := "0123456789abcdfghijklmnpqrsvwxyz"
	good := store + "/" + hash + "-hello-2.12"
	got, ok := storePathOf(store, good)
	require.True(t, ok)
	require.Equal(t, good, got)
	for _, bad := range []string{
		store + "/" + hash,                     // no name
		store + "/" + hash[:31] + "-name",      // short hash
		store + "/" + "e" + hash[1:] + "-name", // a letter Nix's alphabet lacks
		store + "/" + hash + "-name/bin",       // a path inside it, not the object
		store + "/../etc/passwd",               // not under the store
		"/etc/passwd",
		"",
	} {
		_, ok := storePathOf(store, bad)
		require.False(t, ok, bad)
	}

	// The store directory is a parameter: the same object is not one under another prefix.
	_, ok = storePathOf("/opt/nix/store", good)
	require.False(t, ok)
	got, ok = storePathOf("/opt/nix/store", "/opt/nix/store/"+hash+"-hello-2.12")
	require.True(t, ok)
	require.Equal(t, "/opt/nix/store/"+hash+"-hello-2.12", got)
}

func TestStorePrefixIsTheStoreObjectAPathLiesIn(t *testing.T) {
	const store = "/nix/store"
	hash := "0123456789abcdfghijklmnpqrsvwxyz"
	obj := store + "/" + hash + "-gcc-13"
	got, ok := storePrefix(store, obj+"/bin")
	require.True(t, ok)
	require.Equal(t, obj, got)
	got, ok = storePrefix(store, obj)
	require.True(t, ok)
	require.Equal(t, obj, got)
	_, ok = storePrefix(store, "/usr/bin")
	require.False(t, ok)
	_, ok = storePrefix(store, store+"/not-a-store-name/bin")
	require.False(t, ok)

	// A path that climbs out of the object it starts with is not that object: the shell resolves it to another.
	neighbour := store + "/0123456789abcdfghijklmnpqrsvwxyz-other"
	for _, climbing := range []string{obj + "/../" + "0123456789abcdfghijklmnpqrsvwxyz-other/bin", obj + "/./bin", obj + "/bin/.."} {
		_, ok = storePrefix(store, climbing)
		require.False(t, ok, climbing)
	}
	_, ok = storePrefix(store, neighbour+"/bin")
	require.True(t, ok)
	// Separators the shell collapses do not change the object.
	for _, plain := range []string{obj + "/bin/", obj + "//bin", obj + "/"} {
		got, ok = storePrefix(store, plain)
		require.True(t, ok, plain)
		require.Equal(t, obj, got, plain)
	}

	// The store directory is a parameter: another prefix is judged against its own.
	const other = "/opt/nix/store"
	got, ok = storePrefix(other, other+"/"+hash+"-gcc-13/bin")
	require.True(t, ok)
	require.Equal(t, other+"/"+hash+"-gcc-13", got)
	_, ok = storePrefix(other, obj+"/bin")
	require.False(t, ok, "a path under another store directory is not in this one")
}

func TestSortedUniqueSortsAndDedupesWithoutTouchingItsInput(t *testing.T) {
	in := []string{"b", "a", "b", "c", "a"}
	require.Equal(t, []string{"a", "b", "c"}, sortedUnique(in))
	require.Equal(t, []string{"b", "a", "b", "c", "a"}, in)
	require.Empty(t, sortedUnique(nil))
}
