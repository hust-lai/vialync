// keyinstall.go passwordless key install (phase K): writes the public key issued by the
// controller to the managed endpoint's authorized_keys.
//
// This is the Agent-side implementation of option B (peer to peer): it receives a
// "keyinstall:<user>" instruction stream over the tunnel (link primary substream or a
// standalone single session), collects the public key, and then **locally** appends it to the
// target user's authorized_keys (mkdir 0700 / chmod 0600 / line-by-line idempotent dedup /
// never overwrite). The private key always stays on the controller; the public key is
// transmitted only over the end-to-end encrypted tunnel; the CP does not participate in writes.
package agent

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/user"
	"runtime"
	"strings"
	"sync"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
)

// installKeyMu serializes authorized_keys writes to avoid concurrent file corruption or races.
var installKeyMu sync.Mutex

// capKeyInstallSize bounds how much a single keyinstall substream/session may carry (P2-16).
// A malicious/over-sized controller can otherwise flood the collector's buffer forever.
const capKeyInstallSize = 8 * 1024

// installAuthorizedKey appends the public key to the specified system user's ~/.ssh/authorized_keys.
// An empty user means the user the agent is currently running as.
// Permission boundary: the agent running as root can write any user; a non-root agent can only
// write its own user, otherwise an error is returned.
func installAuthorizedKey(sshUser, pubkey string) error {
	installKeyMu.Lock()
	defer installKeyMu.Unlock()

	pubkey = strings.TrimSpace(pubkey)
	if pubkey == "" {
		return fmt.Errorf("public key is empty")
	}
	// P2-17: a single authorized_keys line must not contain an embedded newline/CR,
	// otherwise a crafted value could inject extra lines beyond the intended key.
	if strings.ContainsAny(pubkey, "\r\n") {
		return fmt.Errorf("public key must be a single line")
	}
	// Simple format validation: must start with an algorithm name such as
	// "ssh-rsa"/"ssh-ed25519"/"ecdsa-..." to avoid writing junk.
	if !isSSHPublicKey(pubkey) {
		return fmt.Errorf("invalid SSH public key format (should start with ssh-* / ecdsa-*)")
	}

	home, err := authorizedHome(sshUser)
	if err != nil {
		return err
	}
	dir := home + "/.ssh"
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("failed to create %s: %w", dir, err)
	}
	// P1-S2: never write through a symlinked .ssh dir or authorized_keys. If an attacker (or a
	// misconfigured home) points these at some victim file, refuse instead of overwriting it.
	if fi, err := os.Lstat(dir); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink, refusing to write through it", dir)
	}
	authFile := dir + "/authorized_keys"
	if fi, err := os.Lstat(authFile); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink, refusing to write through it", authFile)
	}
	lines := existingKeys(authFile)
	// Idempotent: skip only if the exact public key already exists. (P3-84) A prefix match was dropped
	// because two distinct keys sharing a prefix (e.g. the same algorithm+comment on different keys) would
	// be wrongly treated as duplicates and the newer one silently not installed.
	already := false
	for _, l := range lines {
		if strings.TrimSpace(l) == pubkey {
			already = true
			break
		}
	}
	if !already {
		lines = append(lines, pubkey)
	}

	out := strings.Join(lines, "\n")
	if out != "" {
		out += "\n"
	}
	// P1-S2: write to a temp file in the same directory (created 0600) then atomically rename into
	// place. A temp+rename avoids partial writes and, unlike a direct O_WRONLY open of the target,
	// never follows whatever entry currently sits at authFile (rename simply replaces it).
	tmp, err := os.CreateTemp(dir, ".authorized_keys-*.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temp key file: %w", err)
	}
	tmpName := tmp.Name()
	_, werr := tmp.WriteString(out)
	cerr := tmp.Close()
	if werr != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("failed to write %s: %w", authFile, werr)
	}
	if cerr != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("failed to close temp key file: %w", cerr)
	}
	if err := os.Chmod(tmpName, 0600); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("failed to chmod temp key file: %w", err)
	}
	if err := os.Rename(tmpName, authFile); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("failed to write %s: %w", authFile, err)
	}
	_ = os.Chmod(dir, 0700)
	return nil
}

// authorizedHome resolves the target system user's home directory and performs the permission
// boundary check.
func authorizedHome(sshUser string) (string, error) {
	if sshUser == "" {
		cur, err := user.Current()
		if err != nil {
			return "", fmt.Errorf("failed to resolve current user: %w", err)
		}
		return cur.HomeDir, nil
	}
	u, err := user.Lookup(sshUser)
	if err != nil {
		return "", fmt.Errorf("target user %s does not exist: %w", sshUser, err)
	}
	// P1-4: a root/SYSTEM agent has no OS-level restriction, but "the controller may choose any account" is a
	// privilege boundary of its own (installing a key for another tenant/root grants that account's shell).
	// Allow the account the agent itself runs as, plus accounts explicitly opted in via key_install_users.
	cur, curErr := user.Current()
	isSelf := curErr == nil && strings.EqualFold(cur.Username, u.Username)
	if isSelf && !isPrivilegedAccount(u) {
		// own, non-privileged account: always allowed
	} else if isSelf || os.Geteuid() == 0 {
		if !keyInstallUserAllowed(u.Username) {
			name := sshUser
			if curErr == nil {
				name = cur.Username
			}
			if isPrivilegedAccount(u) {
				// P1-4 residual: root/Administrator/SYSTEM can be chosen by the controller, and a key written
				// there is persistent shell access beyond the Access Key. Deny privileged accounts by default;
				// the operator must opt in explicitly via key_install_users.
				return "", fmt.Errorf("refusing to install a key for privileged account %s by default; add it to key_install_users to allow this", sshUser)
			}
			return "", fmt.Errorf("agent may install keys only for its own account (%s) or accounts in key_install_users; %s is not allowed", name, sshUser)
		}
	} else {
		// Non-root with a target user that is not itself → no permission to write for others.
		return "", fmt.Errorf("agent has no permission to write user %s's authorized_keys (run the managed endpoint as root)", sshUser)
	}
	if u.HomeDir == "" {
		return "", fmt.Errorf("user %s has an empty home directory", sshUser)
	}
	return u.HomeDir, nil
}

// isPrivilegedAccount reports whether u is an OS-level administrator account (root / Administrator / SYSTEM or
// a Windows account with the well-known RID 500). Installing a key for such an account grants persistent
// privileged shell access, so it is denied unless explicitly opted in (P1-4).
func isPrivilegedAccount(u *user.User) bool {
	if u == nil {
		return false
	}
	name := strings.ToLower(strings.TrimSpace(u.Username))
	if i := strings.LastIndexAny(name, `\/`); i >= 0 {
		name = name[i+1:]
	}
	if name == "root" || name == "administrator" || name == "system" {
		return true
	}
	if u.Uid == "0" {
		return true
	}
	return runtime.GOOS == "windows" && (u.Uid == "S-1-5-18" || strings.HasSuffix(u.Uid, "-500"))
}

// keyInstallUserAllowed reports whether username is opted in via config key_install_users. Used only for a
// root/SYSTEM agent, which otherwise has no OS boundary on which account it writes (P1-4).
func keyInstallUserAllowed(username string) bool {
	cfg, err := config.Load()
	if err != nil || cfg == nil {
		return false
	}
	for _, u := range cfg.KeyInstallUsers {
		if strings.EqualFold(strings.TrimSpace(u), username) {
			return true
		}
	}
	return false
}

// existingKeys reads the existing lines of authorized_keys.
func existingKeys(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		if t := strings.TrimSpace(l); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// isSSHPublicKey crudely determines whether a string is an OpenSSH authorized_keys line
// (starts with an algorithm name).
func isSSHPublicKey(s string) bool {
	for _, p := range []string{"ssh-rsa", "ssh-ed25519", "ecdsa-sha2-", "sk-ecdsa-", "sk-ssh-ed25519"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// keyinstallPrefix is the substream OPEN metadata prefix: keyinstall:<system username>.
const keyinstallPrefix = "keyinstall:"

// singleKeyInstall installs the key in a standalone single session (no mux): it reads a complete
// public key line from conn, writes it to authorized_keys, and writes the result back to conn.
// Used when the CLI goes through a dedicated tunnel (no link daemon running).
func singleKeyInstall(conn io.ReadWriter, sshUser string) error {
	// Read a complete line (an ssh public key line ending in \n) to collect it all.
	// P2-16: cap the per-session buffer so a flooding peer cannot make us buffer unbounded memory.
	lr := io.LimitReader(conn, capKeyInstallSize+1)
	pubkey, err := bufio.NewReader(lr).ReadString('\n')
	if len(pubkey) > capKeyInstallSize {
		return fmt.Errorf("public key exceeds size limit")
	}
	if err != nil && strings.TrimSpace(pubkey) == "" {
		return err
	}
	msg := "OK"
	if werr := installAuthorizedKey(sshUser, pubkey); werr != nil {
		msg = "ERR: " + werr.Error()
	} else {
		log.Info("keyinstall (standalone) ok", zap.String("user", sshUser))
	}
	_, _ = io.WriteString(conn, msg+"\n")
	return nil
}
