//go:build windows

// file_roots_windows.go Windows-specific file-access policy tables: which drives the automatic read-all
// roots cover, and the built-in system locations client paths may never reach.

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// autoReadAllRoots returns one READ-ONLY root per FIXED local disk. Removable media, optical drives, network
// shares and drives without a root directory are skipped: the default read-all policy should cover the
// machine's own disks, not media the user plugs in later (that would also make the advertised root list change
// under the client). The root id is the lowercase drive letter ("c", "d", …) so it stays stable and short in
// audit records; the display name is "C 盘" etc.
func autoReadAllRoots() []FileRootConfig {
	mask, err := windows.GetLogicalDrives()
	if err != nil || mask == 0 {
		return nil
	}
	var out []FileRootConfig
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		letter := string(rune('A' + i))
		rootPath := fmt.Sprintf("%s:\\", letter)
		ptr, perr := windows.UTF16PtrFromString(rootPath)
		if perr != nil {
			continue
		}
		if windows.GetDriveType(ptr) != windows.DRIVE_FIXED {
			continue
		}
		if st, serr := os.Stat(rootPath); serr != nil || !st.IsDir() {
			continue
		}
		out = append(out, FileRootConfig{
			RootID:      strings.ToLower(letter),
			Path:        rootPath,
			DisplayName: fmt.Sprintf("%s 盘", letter),
		})
	}
	return out
}

// builtinDenyPaths is the Windows exclusion list: the OS/program directories plus the system volume's
// hibernate/page files. The agent's own data directory (%ProgramData%\Vialync) is included so a client can
// never read this device's config, secrets or inbox through a read-all root.
func builtinDenyPaths() []string {
	paths := make([]string, 0, 10)
	systemRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if systemRoot == "" {
		systemRoot = `C:\Windows`
	}
	paths = append(paths, systemRoot)
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
		if dir := strings.TrimSpace(os.Getenv(env)); dir != "" {
			paths = append(paths, dir)
		}
	}
	if data := strings.TrimSpace(os.Getenv("ProgramData")); data != "" {
		paths = append(paths, data+`\Vialync`)
	}
	// The per-user data directory (config/identity/Access Key on a portable install) must also be excluded.
	if home := strings.TrimSpace(os.Getenv("USERPROFILE")); home != "" {
		paths = append(paths, filepath.Join(home, ".vialync"))
	}
	sysDrive := strings.TrimSpace(os.Getenv("SystemDrive"))
	if sysDrive == "" {
		sysDrive = `C:`
	}
	for _, name := range []string{
		"Recovery", "Boot", "System Volume Information",
		"pagefile.sys", "hiberfil.sys", "swapfile.sys",
	} {
		paths = append(paths, sysDrive+`\`+name)
	}
	return paths
}
