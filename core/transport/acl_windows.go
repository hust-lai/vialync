//go:build windows

// acl_windows.go applies explicit DACLs on the Windows machine data directories and private key files.
//
// %ProgramData% lets Authenticated Users create files by default and os.Chmod(0700/0600) has NO ACL effect on
// Windows, so the documented "owner-only" protection of the identity store was never actually enforced (P2-16 /
// P1-5). These helpers set real DACLs instead:
//   - the machine data root is SYSTEM/Administrators full + Users read/execute (no create/write);
//   - private dirs/files (identity, identity_seed, generation, machine_id, secrets.yaml) are SYSTEM/Admins only.
package transport

import "golang.org/x/sys/windows"

// machineDataSDDL: SYSTEM + Administrators full control, Built-in Users read + execute, inherited by children.
//
// The DACL is PROTECTED (D:P) on purpose: with "AI" the "Users: create files/write data" ACE that
// %ProgramData% grants its children survived here, so any local user could still create files in the data
// root — and in <root>\control, where dropping exit-request/rotate-key stops the machine-wide agent or
// rotates its keys (P2-16 / P3).
//
// Owner rights (OW) stay at full control so a per-user/portable run or a test process (which owns the
// directory it created) is not locked out; on a machine install the owner is Administrators/SYSTEM, so
// ordinary users still get read/execute only.
const machineDataSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)(A;OICI;0x1200a9;;;BU)"

// privateDirSDDL: SYSTEM + Administrators full control, plus the object owner (so a per-user/portable install's
// own account can still read the store it created; in SYSTEM machine mode the owner is SYSTEM, so normal users
// remain excluded).
const privateDirSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"

// privateFileSDDL: SYSTEM + Administrators + the object owner, full control only.
const privateFileSDDL = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)"

func applyDACL(path, sddl string, protect bool) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return windows.ERROR_INVALID_ACL
	}
	flags := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if protect {
		flags |= windows.SECURITY_INFORMATION(windows.PROTECTED_DACL_SECURITY_INFORMATION)
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, flags, nil, nil, dacl, nil)
}

// ensureMachineDataACL makes the shared machine data root readable but not writable by normal users.
//
// It does nothing when VIALYNC_DATA_DIR overrides the layout: that directory belongs to whoever chose it
// (local testing/staging), so replacing its DACL could lock its owner out.
func ensureMachineDataACL(dir string) {
	if !WindowsMachineMode() {
		return
	}
	_ = applyDACL(dir, machineDataSDDL, true)
}

// ensurePrivateDirACL restricts a directory to SYSTEM and Administrators.
func ensurePrivateDirACL(dir string) { _ = applyDACL(dir, privateDirSDDL, true) }

// ProtectPrivateFile restricts a credential/identity file to SYSTEM and Administrators.
// Exported so core/config can protect secrets.yaml without importing Windows APIs itself.
func ProtectPrivateFile(path string) { _ = applyDACL(path, privateFileSDDL, true) }

// ProtectPrivateFileChecked is ProtectPrivateFile with a returned error, for callers that must fail closed
// when a secret (e.g. the plaintext Access Key) could not actually be restricted.
func ProtectPrivateFileChecked(path string) error { return applyDACL(path, privateFileSDDL, true) }

// ProtectPrivateDir restricts a directory (and the entries created under it) to SYSTEM and Administrators.
// Exported for the agent's session/IPC state dirs, whose os.Chmod(0700) is a no-op on Windows.
func ProtectPrivateDir(path string) { _ = applyDACL(path, privateDirSDDL, true) }
