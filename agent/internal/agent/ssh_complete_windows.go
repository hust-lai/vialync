//go:build windows

// ssh_complete_windows.go Injects an SSH alias tab-completion snippet into the user's
// PowerShell profile so native PowerShell gets the same `ssh user@<alias><TAB>` completion
// that bash/zsh already have.
//
// Why: native PowerShell has no built-in completion from ~/.ssh/config, so without this the
// user must type the full alias. vialync writes `Host <alias>` into ~/.ssh/config when binding,
// and this registered ArgumentCompleter reads those Host entries on each keystroke, so:
//   - aliases bound before OR after injection are both completed;
//   - Git Bash / WSL already complete natively and are unaffected.
//
// Idempotent: the snippet is wrapped in a marked block, so re-running never appends a duplicate.

package agent

import (
	"os"
	"path/filepath"
	"strings"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/log"
)

// sshCompleteHeader/Footer delimit the injected block so ensureSSHCompleter is idempotent.
const (
	sshCompleteHeader = "# >>>vialync: powershell ssh completion>>>"
	sshCompleteFooter = "# <<<vialync: powershell ssh completion<<<"
)

// sshCompleteScript is the PowerShell snippet injected into the user's profile(s).
var sshCompleteScript = "# >>>vialync: powershell ssh completion>>>\n" +
	"# vialync: let `ssh user@<alias><TAB>` auto-complete by reading ~/.ssh/config Host entries.\n" +
	"# Native PowerShell has no built-in completion from .ssh/config; this registers one.\n" +
	"# This marked block is managed automatically by vialync (keep it intact).\n" +
	"Register-ArgumentCompleter -Native -CommandName ssh -ScriptBlock {\n" +
	"    param($commandName, $wordToComplete, $cursorPosition)\n" +
	"    $cfg = Join-Path $env:USERPROFILE '.ssh\\config'\n" +
	"    if (Test-Path $cfg) {\n" +
	"        Get-Content $cfg -ErrorAction SilentlyContinue | Where-Object { $_ -match '^\\s*Host(?:\\s+|$)' } | ForEach-Object {\n" +
	"            (($_ -split 'Host\\s+')[1] -split '[\\s,]+') | Where-Object { $_ -and $_ -notmatch '^[*#].*$' }\n" +
	"        } | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object {\n" +
	"            [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n" +
	"        }\n" +
	"    }\n" +
	"}\n" +
	"# <<<vialync: powershell ssh completion<<<\n"

// ensureSSHCompleter injects the completion snippet into the standard PowerShell profile files
// (pwsh 7+ and Windows PowerShell 5.1), creating them if absent. Idempotent via the marker block.
func ensureSSHCompleter() {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		log.Warn("ssh completion: cannot determine user home dir", zap.Error(err))
		return
	}
	// $PROFILE varies by host, so inject into the two standard profile locations.
	profiles := []string{
		filepath.Join(home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1"),        // pwsh (v7+)
		filepath.Join(home, "Documents", "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1"), // Windows PowerShell (5.1)
	}
	for _, p := range profiles {
		if err := injectProfile(p); err != nil {
			log.Warn("ssh completion: inject profile failed", zap.String("path", p), zap.Error(err))
		}
	}
}

// injectProfile appends the marked completion block to one profile file (idempotent).
func injectProfile(path string) error {
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return err
		}
	}

	existing, _ := os.ReadFile(path)
	if strings.Contains(string(existing), sshCompleteHeader) {
		return nil // already injected
	}

	content := string(existing)
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	content += sshCompleteScript
	// P2-58: write atomically (temp + rename) so a crash mid-write never truncates the profile.
	if err := atomicWriteProfile(path, []byte(content), 0600); err != nil {
		return err
	}
	return nil
}

// removeSSHCompleter removes the vialync completion block from a profile file (called at uninstall).
// Returns whether a block was removed.
func removeSSHCompleter(path string) bool {
	existing, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	before := string(existing)
	after := stripSSHCompleteBlock(before)
	if after == before {
		return false
	}
	if err := atomicWriteProfile(path, []byte(after), 0600); err != nil {
		log.Warn("ssh completion: remove profile block failed", zap.String("path", path), zap.Error(err))
		return false
	}
	return true
}

// CleanupSSHCompleter removes the injected completion block from the standard PowerShell profile files under
// the given user home (called at uninstall so a removed vialync leaves no leftover profile snippet).
// Returns the list of profile files that had a block removed.
func CleanupSSHCompleter(home string) []string {
	if home == "" {
		return nil
	}
	var removed []string
	for _, p := range []string{
		filepath.Join(home, "Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1"),
		filepath.Join(home, "Documents", "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1"),
	} {
		if removeSSHCompleter(p) {
			removed = append(removed, p)
		}
	}
	return removed
}

// stripSSHCompleteBlock removes the marked completion block (header → footer inclusive) from a profile body.
func stripSSHCompleteBlock(content string) string {
	start := strings.Index(content, sshCompleteHeader)
	if start < 0 {
		return content
	}
	end := strings.Index(content[start:], sshCompleteFooter)
	if end < 0 {
		// header without footer: remove from header to end of file
		return content[:start]
	}
	end = start + end + len(sshCompleteFooter)
	after := content[end+1:] // skip past the footer's newline
	// drop a double newline left behind
	after = strings.TrimPrefix(after, "\n")
	return content[:start] + after
}

// atomicWriteProfile writes a profile file atomically (temp + rename) in the same directory.
func atomicWriteProfile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".vialync-profile-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}
