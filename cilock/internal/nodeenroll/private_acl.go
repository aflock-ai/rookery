package nodeenroll

import "fmt"

// sidAdministrators is BUILTIN\Administrators, the owner Windows gives an object
// created by an elevated token or by SYSTEM, whatever the DACL says. An owner
// can rewrite a DACL, but Administrators can always take ownership, so
// accepting them as owner admits no principal that was not already able to
// read the node's key blobs; the DACL still grants only the node's account.
const sidAdministrators = "S-1-5-32-544"

// aclEntry is one ACE of a Windows DACL, reduced to what the privacy rule
// reads. SID is its trustee's string SID; Allow is true only for an
// ACCESS_ALLOWED ACE. Any other type is Allow=false with the SID it names, or
// "?" when the type's layout is not read.
type aclEntry struct {
	SID     string
	Allow   bool
	Inherit bool // OBJECT_INHERIT and CONTAINER_INHERIT: new children get the grant
	Mask    uint32
	// InheritOnly: the ACE applies to children only, not to the object itself.
	InheritOnly bool
	// Unsupported: an ACE type whose grants are not read (a conditional or
	// object ACE). A parent or ancestor holding one is refused: its effect
	// cannot be shown, and it may grant delete rights to a domain user.
	Unsupported bool
}

// pathSecurity is a path's owner and DACL as Windows reports them.
type pathSecurity struct {
	Owner     string
	Protected bool // SE_DACL_PROTECTED: no ACE comes from the parent
	NullDACL  bool // no DACL at all, which grants everyone everything
	Reparse   bool // a junction, symlink or other reparse point
	Entries   []aclEntry
}

// checkPrivateSecurity is the Windows spelling of the Linux rule (a non-symlink
// with no group or other bit): the node's key blobs and registration are
// readable by one account, the one running the node, so anyone else who could
// read them could sign as the node wherever its TPM answers. The pattern is
// cli/private_storage_windows.go's: owner and every grant are the current
// user's SID. A directory's DACL is also protected, so a parent that grants
// Users cannot reach its children. Pure, so it runs and is tested on every OS.
func checkPrivateSecurity(p, me string, s pathSecurity, dir bool) error {
	switch {
	case s.Reparse:
		return fmt.Errorf("%s is a reparse point (symlink or junction), not a private directory or file", p)
	case me == "":
		return fmt.Errorf("%s: the account running this process is unknown, so privacy cannot be judged", p)
	case s.Owner != me && s.Owner != sidAdministrators:
		return fmt.Errorf("%s is owned by %s, not by the account running the node (%s) or BUILTIN\\Administrators", p, s.Owner, me)
	case s.NullDACL:
		return fmt.Errorf("%s has no DACL, which grants every account full access", p)
	case len(s.Entries) == 0:
		return fmt.Errorf("%s has an empty DACL, which grants no account access", p)
	case dir && !s.Protected:
		return fmt.Errorf("%s inherits its DACL from its parent; it must be protected and grant only the account running the node", p)
	}
	for _, e := range s.Entries {
		if !e.Allow || e.SID != me {
			return fmt.Errorf("%s has an ACE for %s (allow=%t); only %s may be granted access", p, e.SID, e.Allow, me)
		}
		if dir && !e.Inherit {
			return fmt.Errorf("%s grants %s on the folder only: files made in it would get a default DACL, so the grant must be inherited by files and folders", p, me)
		}
	}
	return nil
}

// sidLocalSystem is NT AUTHORITY\SYSTEM.
const sidLocalSystem = "S-1-5-18"

// sidTrustedInstaller is NT SERVICE TrustedInstaller, the stock owner of the volume root and of much
// under the Windows directory (measured on Windows Server 2025, 2026-12-08). Named by SID, never by name.
const sidTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// checkTrustedParent judges a directory that already existed above the
// node's own: a state directory is only as private as the path to it. A
// junction, or a directory an unprivileged user made first, would let that
// user redirect where the node (which runs with more rights) creates its
// state. The parent must not be a reparse point and must be owned by the
// running account, SYSTEM or Administrators: whoever made it holds those
// rights anyway, and an ordinary user who pre-created it does not.
func checkTrustedParent(p, me string, s pathSecurity) error {
	switch {
	case s.Reparse:
		return fmt.Errorf("%s is a reparse point (junction or symlink): refusing to create node state through it", p)
	case s.Owner != me && s.Owner != sidAdministrators && s.Owner != sidLocalSystem && s.Owner != sidTrustedInstaller:
		return fmt.Errorf("%s is owned by %s, not by %s, SYSTEM, TrustedInstaller or BUILTIN\\Administrators: refusing to create node state in a directory someone else made", p, s.Owner, me)
	}
	return nil
}

// Access-mask bits that let an account change what a directory holds, or who
// may: FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_DELETE_CHILD, DELETE,
// WRITE_DAC, WRITE_OWNER, and the generic write, all and maximum-allowed
// rights an unmapped mask can carry.
const writesChildren = 0x2 | 0x4 | 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000 | 0x02000000

// trustedPrincipals are the accounts that may write a directory the node's
// own state lives in: the node's account, SYSTEM, Administrators, CREATOR
// OWNER (a placeholder replaced by whoever creates a child) and
// TrustedInstaller.
func trustedPrincipal(sid, me string) bool {
	switch sid {
	case me, sidLocalSystem, sidAdministrators, sidTrustedInstaller, "S-1-3-0":
		return true
	}
	return false
}

// checkParentGrants refuses an existing directory that holds the node's own
// state directory when an account outside trustedPrincipal may add to, delete
// from or re-permission it: that account could rename the protected directory
// away and take the enrollment off its configured path. A directory the node
// creates itself is private and needs no such check; the shared ProgramData
// above it is not judged here, since the platform lets Users add folders to
// it by design.
func checkParentGrants(p, me string, s pathSecurity) error {
	if s.NullDACL {
		return fmt.Errorf("%s has no DACL, which lets every account replace what it holds", p)
	}
	for _, e := range s.Entries {
		if e.Unsupported {
			return fmt.Errorf("%s has an ACE of a type this check does not read: refusing to keep node state in it", p)
		}
		// An ACE that applies to children only does not bear on the parent itself,
		// and the protected state directory inherits nothing.
		if e.Allow && !e.InheritOnly && !trustedPrincipal(e.SID, me) && e.Mask&writesChildren != 0 {
			return fmt.Errorf("%s grants %s rights (mask 0x%x) to add, delete or re-permission what it holds: refusing to keep node state in it", p, e.SID, e.Mask)
		}
	}
	return nil
}

// Rights that let an account rename or remove a directory it does not own, or
// change who may: FILE_DELETE_CHILD (on the parent), DELETE, WRITE_DAC,
// WRITE_OWNER, and the generic write, all and maximum-allowed bits.
const renamesOrReowns = 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000 | 0x02000000

// checkAncestor judges a directory somewhere above the node's own. Whoever can
// rename or remove any ancestor takes the whole enrollment off its configured
// path, so each existing ancestor, the volume root included, must be owned by a
// trusted account and grant no untrusted one the rights in renamesOrReowns. It
// may let Users add folders (C:\ProgramData does, by design): that cannot move
// what is already there. An ACE that applies to children only does not bear on
// the ancestor itself, and a type we cannot read is refused.
func checkAncestor(p, me string, s pathSecurity) error {
	if err := checkTrustedParent(p, me, s); err != nil {
		return err
	}
	if s.NullDACL {
		return fmt.Errorf("%s has no DACL, which lets every account rename it", p)
	}
	for _, e := range s.Entries {
		switch {
		case e.Unsupported:
			return fmt.Errorf("%s, above the node's state, has an ACE of a type this check does not read", p)
		case e.Allow && !e.InheritOnly && !trustedPrincipal(e.SID, me) && e.Mask&renamesOrReowns != 0:
			return fmt.Errorf("%s, above the node's state, lets %s rename, delete or re-permission it (mask 0x%x)", p, e.SID, e.Mask)
		}
	}
	return nil
}
