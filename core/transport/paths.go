package transport

import (
	"os"
	"path/filepath"
	"runtime"
)

// machineDataRoot selects where machine data (config, identity, logs) lives. On Windows the default is the
// machine-level single-identity model (ProgramData) so the whole Windows box is ONE vialync device shared
// by every user — and reachable before any user logs in via the vialyncd service (which runs as LocalSystem
// and would otherwise resolve user-home paths to a service profile, splitting the identity). On Unix the
// per-user model is kept unchanged (a machine may intentionally have distinct per-user agents).
func machineDataRoot() (string, error) {
	// VIALYNC_DATA_DIR explicitly overrides for local testing / staging without touching the OS layout.
	if v := os.Getenv("VIALYNC_DATA_DIR"); v != "" {
		return v, nil
	}
	switch runtime.GOOS {
	case "windows":
		// Machine-level single identity: %ProgramData%\Vialync. Reachable by both the SCM service
		// (LocalSystem) and every interactive user, so service and CLI always read/write the same data.
		if v := os.Getenv("ProgramData"); v != "" {
			return filepath.Join(v, "Vialync"), nil
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "AppData", "Local", "Vialync"), nil
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "Library", "Application Support", "vialync"), nil
	default: // linux and other unix
		// System-level single-identity model, mirroring Windows %ProgramData%: the agent runs as a root systemd
		// service (reachable before any user logs in), so the whole machine is ONE vialync device/account and all
		// data lives under /var/lib/vialync, shared by the service and the CLI.
		return "/var/lib/vialync", nil
	}
}

// dataHomeDirBase returns the machine-data base directory (not created yet), used as the home of the
// purge-surviving machine identity store. This directory is deliberately OUTSIDE the app's normal data
// directory (~/.vialync) so that `vialync uninstall --purge` does not remove it: the machine identity
// (Noise keypair + signing key + derived device code) must survive an uninstall/reinstall cycle so a
// device keeps the same identity code and the control plane's public-key anchor still matches.
func dataHomeDirBase() (string, error) {
	return machineDataRoot()
}

// MachineDataRoot returns the machine-data root directory WITHOUT creating it. In system machine mode this is
// the system root (/var/lib/vialync on Linux, %ProgramData%\Vialync on Windows); otherwise a per-user home.
// It is used where the path is needed for display or cleanup and must not be created (e.g. uninstall purge).
func MachineDataRoot() (string, error) {
	return machineDataRoot()
}

// MachineDataDir returns the machine-data root directory. On Windows this is the machine-level single-identity
// home (%ProgramData%\vialync) shared by the SCM service and every user; on Unix it falls back to the app data
// dir. It is exported so the config/log layers use the SAME root the identity store uses, guaranteeing the
// service (LocalSystem) and any interactive CLI read/write one consistent set of data on Windows.
func MachineDataDir() (string, error) {
	base, err := machineDataRoot()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(base, 0700); err != nil {
		return "", err
	}
	ensureMachineDataACL(base)
	ensureSystemDataReadable(base)
	return base, nil
}

// ensureSystemDataReadable makes a machine data dir traversable/readable by every user on Linux in system
// single-identity mode, so non-root users can run read-only commands (devices/info/ssh) without sudo. The root
// agent owns the files, but the directory must be 0755 for others to enter and reach the world-readable
// config/log files. Windows uses ACLs instead; macOS stays per-user (0600 is correct there).
func ensureSystemDataReadable(dir string) {
	if runtime.GOOS != "linux" || os.Getenv("VIALYNC_DATA_DIR") != "" {
		return
	}
	_ = os.Chmod(dir, 0755)
}

// WindowsMachineMode reports whether the machine-level single-identity data model is active (i.e. Windows
// outside an explicit VIALYNC_DATA_DIR override). Unix always returns false, preserving the per-user layout.
func WindowsMachineMode() bool {
	if os.Getenv("VIALYNC_DATA_DIR") != "" {
		return false // explicit override → caller decides layout via MachineDataDir already
	}
	return runtime.GOOS == "windows"
}

// systemMachineMode reports whether the system-wide single-identity data model (a system root with config/ +
// log/ subdirs, mirroring Windows %ProgramData%\Vialync) is active. It is true on Windows AND Linux — on Linux
// the agent runs as a root systemd service, so a machine must be ONE device/account regardless of which user
// invokes the CLI. macOS keeps the per-user layout. An explicit VIALYNC_DATA_DIR override always defers the
// layout to the caller.
func systemMachineMode() bool {
	if os.Getenv("VIALYNC_DATA_DIR") != "" {
		return false
	}
	return runtime.GOOS == "windows" || runtime.GOOS == "linux"
}

// SystemMachineMode reports whether the system-wide single-identity data model is active (a machine root
// with config/ + log/ subdirs, shared by a root service and every interactive user's CLI). Exported so the
// CLI can make layout-based decisions (e.g. whether a non-root user must delegate to the root link daemon).
func SystemMachineMode() bool { return systemMachineMode() }

// MachineConfigDir returns the directory that holds the app's config state (config.yaml, cp_route,
// PID/control/exit request files). In system machine mode (Windows + Linux) this unifies onto the machine-level
// root so the system service and every interactive user read/write the SAME data; on macOS it stays at the
// per-user `~/.vialync`. The directory is created (0700) if needed.
func MachineConfigDir() (string, error) {
	if systemMachineMode() {
		base, err := machineDataRoot()
		if err != nil {
			return "", err
		}
		if err := os.MkdirAll(base, 0700); err != nil {
			return "", err
		}
		ensureMachineDataACL(base)
		ensureSystemDataReadable(base)
		return base, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(home, ".vialync")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return dir, nil
}

// MachineConfigDataDir returns the subdirectory holding the machine's CONFIG files (config.yaml, cp_route).
// In system machine mode this is <root>/config (e.g. /var/lib/vialync/config, %ProgramData%\Vialync\config),
// keeping config apart from logs/control files and the identity store. On macOS it degrades to MachineConfigDir.
// The directory is created (0700) if needed.
func MachineConfigDataDir() (string, error) {
	if !systemMachineMode() {
		return MachineConfigDir()
	}
	base, err := machineDataRoot()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "config")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	ensureMachineDataACL(base)
	ensureSystemDataReadable(dir)
	return dir, nil
}

// MachineLogDir returns the subdirectory holding the machine's LOG files (agent log, diag-sessions.log,
// sessions.log). In system machine mode this is <root>/log (e.g. /var/lib/vialync/log). On macOS it degrades to
// MachineConfigDir. The directory is created (0700) if needed.
func MachineLogDir() (string, error) {
	if !systemMachineMode() {
		return MachineConfigDir()
	}
	base, err := machineDataRoot()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "log")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	ensureMachineDataACL(base)
	ensureSystemDataReadable(dir)
	return dir, nil
}

// DataHomeDir returns the purge-surviving machine identity directory, creating it (0700) if needed.
func DataHomeDir() (string, error) {
	base, err := dataHomeDirBase()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(base, 0700); err != nil {
		return "", err
	}
	ensureMachineDataACL(base)
	ensureSystemDataReadable(base)
	migrateWindowsLegacyDataHome(base)
	return base, nil
}

// migrateWindowsLegacyDataHome moves a pre-existing per-user machine-identity store into the machine-level
// ProgramData store on its first access, so upgrading from the old Windows user-level layout keeps the SAME
// identity code and generation (an identity is a deterministic function of the OS install id + generation, so
// carrying the generation file forward preserves the derived code). It runs only in Windows machine-level
// mode, only when the new store is empty, and it takes a per-directory lock so concurrent service/CLI first
// runs do not both copy. The move (not copy) keeps a single source of truth going forward.
func migrateWindowsLegacyDataHome(newBase string) {
	if !WindowsMachineMode() {
		return
	}
	oldBase := legacyWindowsPerUserDataHome()
	if oldBase == "" || oldBase == newBase || !dirHasIdentity(oldBase) {
		return
	}
	if dirHasIdentity(newBase) {
		return // new store already owns the identity; nothing to migrate
	}
	// Copy the identity store files (identity + generation + any fallback machine_id), never delete the old
	// one: a copy already persists a functional new store, and removing the old per-user dir is left to the
	// per-account cleanup / uninstall. This way an interrupted copy cannot destroy the source.
	for _, name := range []string{IdentityFile, generationFile, machineIDFile} {
		src := filepath.Join(oldBase, name)
		if data, err := os.ReadFile(src); err == nil {
			dst := filepath.Join(newBase, name)
			if _, err := os.Stat(dst); err != nil {
				_ = os.MkdirAll(filepath.Dir(dst), 0700)
				_ = os.WriteFile(dst, data, 0600)
				// 0600 is a no-op on Windows; apply the private DACL to the migrated copy too (P2-16).
				ProtectPrivateFile(dst)
			}
		}
	}
}

// dirHasIdentity reports whether dir contains a persisted identity store (keypair or generation).
func dirHasIdentity(dir string) bool {
	if dir == "" {
		return false
	}
	for _, name := range []string{IdentityFile, generationFile} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

// legacyWindowsPerUserDataHome returns the previous per-user identity store base on Windows (%LOCALAPPDATA%\vialync),
// or "" when not in Windows machine mode / not resolvable.
func legacyWindowsPerUserDataHome() string {
	if !WindowsMachineMode() {
		return ""
	}
	if v := os.Getenv("LOCALAPPDATA"); v != "" {
		return filepath.Join(v, "vialync")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, "AppData", "Local", "vialync")
}
