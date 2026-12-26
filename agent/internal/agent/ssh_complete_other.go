//go:build !windows

package agent

// CleanupSSHCompleter strips the injected PowerShell ssh-completion snippet from profile files. On
// non-Windows platforms there is nothing to clean (the snippet is PowerShell-only), so this is a no-op.
func CleanupSSHCompleter(home string) []string {
	return nil
}
