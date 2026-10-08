// jade:ring local
package auth

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// The policy half of the Windows state-directory check, run on every platform.
// The Windows tests prove the DACL read against real ACLs.
func TestFirstBroadGrant(t *testing.T) {
	const (
		me            = "S-1-5-21-1-2-3-1001"
		system        = "S-1-5-18"
		admins        = "S-1-5-32-544"
		everyone      = "S-1-1-0"
		users         = "S-1-5-32-545"
		authenticated = "S-1-5-11"
		other         = "S-1-5-21-1-2-3-1002"
	)
	trusted := map[string]bool{me: true, system: true, admins: true}
	const (
		fileGenericRead = 0x00120089 // FILE_GENERIC_READ
		full            = 0x001f01ff // FILE_ALL_ACCESS
	)
	for _, tc := range []struct {
		name    string
		entries []aclEntry
		broad   bool
	}{
		{"only the owner, SYSTEM and Administrators", []aclEntry{{me, full}, {system, full}, {admins, full}}, false},
		{"Everyone can read", []aclEntry{{me, full}, {everyone, fileGenericRead}}, true},
		{"Users can read", []aclEntry{{me, full}, {users, fileGenericRead}}, true},
		{"Authenticated Users can read", []aclEntry{{me, full}, {authenticated, fileGenericRead}}, true},
		{"another account can read", []aclEntry{{me, full}, {other, fileGenericRead}}, true},
		{"a generic read right", []aclEntry{{everyone, aclGenericRead}}, true},
		{"a generic all right", []aclEntry{{users, aclGenericAll}}, true},
		{"write without read is still too broad", []aclEntry{{users, aclFileAddFile}}, true},
		{"the right to change the ACL", []aclEntry{{everyone, aclWriteDAC}}, true},
		{"the right to take ownership", []aclEntry{{everyone, aclWriteOwner}}, true},
		{"delete", []aclEntry{{everyone, aclDelete}}, true},
		{"traverse, attributes and synchronize only", []aclEntry{{me, full}, {everyone, 0x00100000 | 0x20 | 0x80}}, false},
		{"no entries at all", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, found := firstBroadGrant(tc.entries, trusted)
			require.Equal(t, tc.broad, found)
		})
	}
}

func TestFirstBroadGrantNamesTheFirstOffender(t *testing.T) {
	trusted := map[string]bool{"S-1-5-18": true}
	got, found := firstBroadGrant([]aclEntry{
		{"S-1-5-18", aclGenericAll},
		{"S-1-5-11", aclFileListDirectory},
		{"S-1-1-0", aclGenericAll},
	}, trusted)
	require.True(t, found)
	require.Equal(t, "S-1-5-11", got.SID)
}
