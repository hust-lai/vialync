//go:build windows

package transport

import (
	"golang.org/x/sys/windows/registry"
)

// windowsMachineID returns the stable Windows installation identifier (MachineGuid), lowercase.
func windowsMachineID() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Cryptography`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	// MachineGuid is stored as a REG_SZ string under this key.
	if v, _, err := k.GetStringValue("MachineGuid"); err == nil {
		return v
	}
	return ""
}
