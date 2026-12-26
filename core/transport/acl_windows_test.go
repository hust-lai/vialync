//go:build windows

package transport

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// TestMachineDataACLDropsInheritedUserWrite pins P2-16: the machine data root must not keep the
// "Users: create files/write data" ACE that %ProgramData% grants its children. Without this, any local user
// could create files in <root>\control (exit-request / rotate-key / <session-id>) and stop the machine-wide
// agent or disconnect sessions.
func TestMachineDataACLDropsInheritedUserWrite(t *testing.T) {
	t.Setenv("VIALYNC_DATA_DIR", "") // pin the machine layout
	dir := t.TempDir()
	// Seed the shape ProgramData gives its children: Users read/execute plus create/write.
	const seeded = "D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x116;;;BU)"
	if err := applyDACL(dir, seeded, false); err != nil {
		t.Fatalf("seed ACL: %v", err)
	}
	defer func() {
		// The machine DACL leaves this account read/execute only; restore owner control so the temp-dir
		// cleanup can remove it (the owner may always rewrite the DACL).
		_ = applyDACL(dir, "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", true)
	}()

	ensureMachineDataACL(dir)

	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("read ACL: %v", err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatalf("read control: %v", err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("machine data DACL must be protected (no inherited ACEs), control=%#x", control)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		t.Fatalf("read DACL: dacl=%v err=%v", dacl, err)
	}
	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		t.Fatalf("users sid: %v", err)
	}
	const writeBits = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA |
		windows.FILE_WRITE_ATTRIBUTES | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER |
		windows.GENERIC_WRITE
	sawUsers := false
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatalf("ace %d: %v", i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !sid.Equals(users) {
			continue
		}
		sawUsers = true
		if ace.Mask&writeBits != 0 {
			t.Errorf("Users ACE still grants write bits: mask=%#x", ace.Mask)
		}
	}
	if !sawUsers {
		t.Fatalf("machine data root lost the Users read/execute ACE")
	}
}
