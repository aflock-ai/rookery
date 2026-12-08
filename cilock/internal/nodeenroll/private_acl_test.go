// jade:ring local

package nodeenroll

import (
	"strings"
	"testing"
)

const (
	sidMe     = "S-1-5-21-1-2-3-1001"
	sidSystem = "S-1-5-18"
	sidAdmins = "S-1-5-32-544"
	sidUsers  = "S-1-5-32-545"
	sidAll    = "S-1-1-0"
)

func own(entries ...aclEntry) pathSecurity {
	return pathSecurity{Owner: sidMe, Protected: true, Entries: entries}
}

func allow(sid string) aclEntry { return aclEntry{SID: sid, Allow: true, Inherit: true} }

// Every way a Windows path can be reachable by someone else is refused, and
// the one shape the node creates for itself is not. Each refusal names why.
func TestCheckPrivateSecurity(t *testing.T) {
	for _, tc := range []struct {
		name string
		s    pathSecurity
		dir  bool
		want string // "" credits; else a substring of the refusal
	}{
		{"own protected dir", own(allow(sidMe)), true, ""},
		{"own file, inherited ACE, not protected", pathSecurity{Owner: sidMe, Entries: []aclEntry{allow(sidMe)}}, false, ""},
		{"dir inherits from its parent", pathSecurity{Owner: sidMe, Entries: []aclEntry{allow(sidMe)}}, true, "inherits"},
		{"Users granted", own(allow(sidMe), allow(sidUsers)), true, sidUsers},
		{"Everyone granted", own(allow(sidMe), allow(sidAll)), false, sidAll},
		{"Administrators granted", own(allow(sidMe), allow(sidAdmins)), true, sidAdmins},
		{"SYSTEM granted", own(allow(sidMe), allow(sidSystem)), true, sidSystem},
		{"a deny ACE is not a grant we read", own(aclEntry{SID: sidMe, Allow: false}), false, "allow=false"},
		{"owned by Administrators (what an elevated token creates)", pathSecurity{Owner: sidAdmins, Protected: true, Entries: []aclEntry{allow(sidMe)}}, true, ""},
		{"owned by Users", pathSecurity{Owner: sidUsers, Protected: true, Entries: []aclEntry{allow(sidMe)}}, true, "owned by " + sidUsers},
		{"null DACL", pathSecurity{Owner: sidMe, Protected: true, NullDACL: true}, true, "no DACL"},
		{"empty DACL", own(), true, "empty DACL"},
		{"reparse point", pathSecurity{Owner: sidMe, Protected: true, Reparse: true, Entries: []aclEntry{allow(sidMe)}}, true, "reparse"},
		{"dir grant for this folder only", own(aclEntry{SID: sidMe, Allow: true}), true, "folder only"},
		{"file grant need not inherit", own(aclEntry{SID: sidMe, Allow: true}), false, ""},
		{"unreadable ACE type", own(allow(sidMe), aclEntry{SID: "?"}), false, "ACE for ?"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkPrivateSecurity(`C:\n`, sidMe, tc.s, tc.dir)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("got %v, want a refusal naming %q", err, tc.want)
			}
		})
	}
	if err := checkPrivateSecurity(`C:\n`, "", own(allow(sidMe)), true); err == nil {
		t.Fatal("an unknown current account must refuse, never credit")
	}
}

// A directory above the node's own is trusted only when it is not a reparse
// point and its owner is an account that could redirect the node anyway.
func TestCheckTrustedParent(t *testing.T) {
	for _, tc := range []struct {
		name string
		s    pathSecurity
		want string
	}{
		{"made by the node's account", pathSecurity{Owner: sidMe}, ""},
		{"made by SYSTEM", pathSecurity{Owner: sidSystem}, ""},
		{"made by Administrators", pathSecurity{Owner: sidAdmins}, ""},
		{"owned by TrustedInstaller, as C:\\ is", pathSecurity{Owner: sidTrustedInstaller}, ""},
		{"pre-created by another user", pathSecurity{Owner: "S-1-5-21-1-2-3-1002"}, "someone else made"},
		{"a junction, even one we own", pathSecurity{Owner: sidMe, Reparse: true}, "reparse point"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkTrustedParent(`C:\ProgramData\cilockd`, sidMe, tc.s)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("got %v, want a refusal naming %q", err, tc.want)
			}
		})
	}
}

// A trusted-owner parent that lets Users delete or add children is refused:
// the protected state directory could be renamed away. Read-only and execute
// grants to Users are fine, and so are the trusted accounts' write grants.
func TestCheckParentGrants(t *testing.T) {
	const (
		read       = 0x1200a9 // FILE_GENERIC_READ|FILE_GENERIC_EXECUTE
		deleteKid  = 0x40
		addFolders = 0x4
		fullAll    = 0x1f01ff
	)
	e := func(sid string, mask uint32) aclEntry { return aclEntry{SID: sid, Allow: true, Mask: mask} }
	for _, tc := range []struct {
		name string
		s    pathSecurity
		want string
	}{
		{"users read only", pathSecurity{Entries: []aclEntry{e(sidUsers, read), e(sidSystem, fullAll), e(sidAdmins, fullAll)}}, ""},
		{"the node's account full", pathSecurity{Entries: []aclEntry{e(sidMe, fullAll)}}, ""},
		{"users may delete children", pathSecurity{Entries: []aclEntry{e(sidUsers, read|deleteKid)}}, "add, delete or re-permission"},
		{"everyone may add folders", pathSecurity{Entries: []aclEntry{e(sidAll, addFolders)}}, sidAll},
		{"null DACL", pathSecurity{NullDACL: true}, "no DACL"},
		{"inherit-only users write does not bear on the parent", pathSecurity{Entries: []aclEntry{e(sidMe, fullAll), {SID: sidUsers, Allow: true, Mask: deleteKid | addFolders, InheritOnly: true}}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkParentGrants(`C:\ProgramData\cilockd`, sidMe, tc.s)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("got %v, want a refusal naming %q", err, tc.want)
			}
		})
	}
}

// Every ancestor of the state directory is judged, not only its parent: an
// ordinary user's folder anywhere above could be renamed away. The platform's
// own shape (ProgramData lets Users add folders) passes.
func TestCheckAncestor(t *testing.T) {
	const (
		read      = 0x1200a9
		addFolder = 0x4
		deleteKid = 0x40
		fullAll   = 0x1f01ff
	)
	e := func(sid string, mask uint32) aclEntry { return aclEntry{SID: sid, Allow: true, Mask: mask} }
	io := func(sid string, mask uint32) aclEntry {
		return aclEntry{SID: sid, Allow: true, Mask: mask, InheritOnly: true}
	}
	for _, tc := range []struct {
		name string
		s    pathSecurity
		want string
	}{
		{"ProgramData: Users add folders, CREATOR OWNER inherit-only full", pathSecurity{Owner: sidSystem,
			Entries: []aclEntry{e(sidUsers, read|addFolder), e(sidSystem, fullAll), e(sidAdmins, fullAll), io("S-1-3-0", fullAll)}}, ""},
		{"owned by an ordinary user", pathSecurity{Owner: "S-1-5-21-1-2-3-1002", Entries: []aclEntry{e(sidMe, fullAll)}}, "someone else made"},
		{"Users may delete children", pathSecurity{Owner: sidSystem, Entries: []aclEntry{e(sidUsers, read|deleteKid)}}, "rename, delete or re-permission"},
		{"inherit-only Users delete does not bear on it", pathSecurity{Owner: sidSystem, Entries: []aclEntry{e(sidSystem, fullAll), io(sidUsers, deleteKid)}}, ""},
		{"conditional ACE", pathSecurity{Owner: sidSystem, Entries: []aclEntry{e(sidSystem, fullAll), {SID: "?", Unsupported: true}}}, "does not read"},
		{"null DACL", pathSecurity{Owner: sidSystem, NullDACL: true}, "no DACL"},
		{"a reparse point", pathSecurity{Owner: sidSystem, Reparse: true}, "reparse"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkAncestor(`C:\x`, sidMe, tc.s)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("got %v, want a refusal naming %q", err, tc.want)
			}
		})
	}
	if err := checkParentGrants(`C:\p`, sidMe, pathSecurity{Entries: []aclEntry{{SID: "?", Unsupported: true}}}); err == nil {
		t.Fatal("a parent with an ACE type we cannot read was credited")
	}
}
