// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build windows

package auth

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	sidLocalSystem    = "S-1-5-18"
	sidAdministrators = "S-1-5-32-544"
	sidCreatorOwner   = "S-1-3-0"
)

// checkStateDirectoryACL refuses a CILOCK_STATE_DIR whose DACL lets anyone but
// the current user, SYSTEM and Administrators read or change what it holds
// (#11672). It stands in for the owner-only mode check Windows cannot express.
//
// Every failure refuses. A directory whose ACL cannot be read, whose owner is
// someone else, that has no DACL or a NULL one (both mean "everyone"), or that
// carries an access entry type this code does not parse, is not shown to be
// private, so it is refused rather than assumed to be.
func checkStateDirectoryACL(dir string) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("CILOCK_STATE_DIR: cannot identify the current user, so the ACL of %s cannot be verified: %w", dir, err)
	}
	me := user.User.Sid.String()
	trusted := map[string]bool{me: true, sidLocalSystem: true, sidAdministrators: true, sidCreatorOwner: true}

	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("CILOCK_STATE_DIR: cannot read the ACL of %s, so it is not shown to be private: %w", dir, err)
	}
	if sd == nil {
		return fmt.Errorf("CILOCK_STATE_DIR: %s returned no security descriptor, so it is not shown to be private", dir)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("CILOCK_STATE_DIR: cannot read the owner of %s: %v", dir, err)
	}
	if !trusted[owner.String()] {
		return fmt.Errorf("CILOCK_STATE_DIR %s is owned by %s, not by you, SYSTEM or Administrators; %s", dir, accountName(owner.String()), fixHint(dir, me))
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("CILOCK_STATE_DIR: %s has no readable DACL (no DACL grants every user access): %w", dir, err)
	}
	if dacl == nil {
		return fmt.Errorf("CILOCK_STATE_DIR %s has a NULL DACL, which grants every user full access; %s", dir, fixHint(dir, me))
	}
	entries := make([]aclEntry, 0, dacl.AceCount)
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("CILOCK_STATE_DIR: cannot read access entry %d of %s: %w", i, dir, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			entries = append(entries, aclEntry{SID: sid.String(), Mask: uint32(ace.Mask)})
		case windows.ACCESS_DENIED_ACE_TYPE:
			// A deny narrows access and never widens it, so it cannot make the
			// directory less private.
		default:
			return fmt.Errorf("CILOCK_STATE_DIR: %s has an access entry of type %d that this check does not understand, so it is not shown to be private", dir, ace.Header.AceType)
		}
	}
	if bad, found := firstBroadGrant(entries, trusted); found {
		return fmt.Errorf("CILOCK_STATE_DIR %s grants %s access (rights 0x%08x) to the credential store; %s", dir, accountName(bad.SID), bad.Mask, fixHint(dir, me))
	}
	return nil
}

// fixHint is the command that makes dir private to the current user, ready to
// paste. /inheritance:r drops the entries inherited from the parent, which is
// where an Everyone or Users entry usually comes from.
func fixHint(dir, meSID string) string {
	return fmt.Sprintf("restrict it to your account with: icacls \"%s\" /inheritance:r /grant:r \"%s:(OI)(CI)F\" /grant:r \"*%s:(OI)(CI)F\"", dir, bareAccount(meSID), sidLocalSystem)
}

// bareAccount is the account in the form icacls accepts, DOMAIN\name, or *SID
// when the SID has no name.
func bareAccount(sidString string) string {
	if sid, err := windows.StringToSid(sidString); err == nil {
		if account, domain, _, err := sid.LookupAccount(""); err == nil {
			if domain == "" {
				return account
			}
			return domain + `\` + account
		}
	}
	return "*" + sidString
}

// accountName renders a SID as DOMAIN\name, or as the SID when it has no name.
func accountName(sidString string) string {
	sid, err := windows.StringToSid(sidString)
	if err != nil {
		return sidString
	}
	account, domain, _, err := sid.LookupAccount("")
	if err != nil {
		return sidString
	}
	if domain == "" {
		return account + " (" + sidString + ")"
	}
	return domain + `\` + account + " (" + sidString + ")"
}
