package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/hust-lai/vialync/agent/internal/agent"
	"github.com/hust-lai/vialync/core/config"
)

// accountStatusInfo is the local status view of "who is logged in" and "which account this device's root
// authorized to manage its long-lived password". Emails may be masked before display in the unelevated view.
type accountStatusInfo struct {
	LoginKnown        bool   `json:"login_known"`
	LoggedIn          bool   `json:"logged_in"`
	Email             string `json:"email,omitempty"`
	AuthzKnown        bool   `json:"authz_known"`
	AuthorizedAccount string `json:"authorized_account,omitempty"`
	AuthorizedAt      int64  `json:"authorized_at,omitempty"`
	AuthzSyncedAt     int64  `json:"authorization_synced_at,omitempty"`
}

func (info *accountStatusInfo) fillAuthorization() {
	cache := agent.LoadAuthorizationCache()
	if cache == nil {
		return // never synced yet (or unreadable) — distinct from a confirmed "unauthorized"
	}
	info.AuthzKnown = true
	info.AuthorizedAccount = strings.TrimSpace(cache.Account)
	info.AuthorizedAt = cache.AuthorizedAt
	info.AuthzSyncedAt = cache.SyncedAt
}

// collectAccountStatusInfo gathers login state from config.Load (which merges secrets.yaml) and the
// CP-synced authorization cache. Used by elevated/root status and inside the root link daemon; unelevated
// callers that cannot read root-owned config delegate to the daemon or fall back to the public config.
func collectAccountStatusInfo() accountStatusInfo {
	var info accountStatusInfo
	if cfg, err := config.Load(); err == nil && cfg != nil {
		info.LoginKnown = true
		info.LoggedIn = cfg.Token != ""
		info.Email = strings.TrimSpace(cfg.Email)
	} else if pub := loadPublicConfig(); pub != nil {
		info.Email = strings.TrimSpace(pub.Email)
	}
	info.fillAuthorization()
	return info
}

func collectAccountStatusInfoFor(cfg *config.Config) accountStatusInfo {
	var info accountStatusInfo
	if cfg != nil {
		info.LoginKnown = true
		info.LoggedIn = cfg.Token != ""
		info.Email = strings.TrimSpace(cfg.Email)
	}
	info.fillAuthorization()
	return info
}

// loadLiteAccountStatusInfo serves the unelevated `vialync status` view. On a Linux system-mode host the
// root-owned config/cache are unreadable by a normal user, so ask the root link daemon (which returns the
// same info already masked); otherwise read locally and mask.
func loadLiteAccountStatusInfo() accountStatusInfo {
	if _, err := config.Load(); err != nil && daemonDelegate {
		if rep, err := requestRead("status-account"); err == nil {
			var info accountStatusInfo
			if jerr := json.Unmarshal([]byte(strings.TrimSpace(rep.Msg)), &info); jerr == nil {
				return info
			}
		}
	}
	return maskedAccountStatusInfo(collectAccountStatusInfo())
}

func maskedAccountStatusInfo(info accountStatusInfo) accountStatusInfo {
	if info.Email != "" {
		info.Email = maskAccountEmail(info.Email)
	}
	if info.AuthorizedAccount != "" {
		info.AuthorizedAccount = maskAccountEmail(info.AuthorizedAccount)
	}
	return info
}

// maskAccountEmail keeps the first character of the local part and the domain so the machine owner can
// recognize the account without exposing the full address to everyone using a shared/public computer.
func maskAccountEmail(email string) string {
	email = strings.TrimSpace(email)
	if email == "" {
		return ""
	}
	at := strings.LastIndex(email, "@")
	if at <= 0 {
		r := []rune(email)
		if len(r) == 0 {
			return ""
		}
		return string(r[0]) + "***"
	}
	local := []rune(email[:at])
	domain := email[at+1:]
	if len(local) == 0 {
		return "***@" + domain
	}
	return string(local[0]) + "***@" + domain
}

// formatAccountStatusLines renders the login-account / root-authorization status lines. Kept pure so the
// logged-in, unauthorized, authorized, masked and unsynced combinations are unit-testable.
func formatAccountStatusLines(info accountStatusInfo) []string {
	var lines []string
	switch {
	case info.LoginKnown && info.LoggedIn:
		if info.Email != "" {
			lines = append(lines, fmt.Sprintf("%s: %s", padCell("登录账号", 13), info.Email))
		} else {
			lines = append(lines, fmt.Sprintf("%s: 已登录（账号信息缺失，建议重新 `vialync login`）", padCell("登录账号", 13)))
		}
	case info.LoginKnown:
		lines = append(lines, fmt.Sprintf("%s: 未登录", padCell("登录账号", 13)))
	case info.Email != "":
		lines = append(lines, fmt.Sprintf("%s: %s（登录状态需管理员确认）", padCell("登录账号", 13), info.Email))
	default:
		lines = append(lines, fmt.Sprintf("%s: —（需管理员权限确认登录状态）", padCell("登录账号", 13)))
	}

	if !info.AuthzKnown {
		lines = append(lines, fmt.Sprintf("%s: —（尚未与 CP 同步）", padCell("授权状态", 13)))
		return lines
	}
	if info.AuthorizedAccount != "" {
		lines = append(lines, fmt.Sprintf("%s: %s", padCell("授权账号", 13), info.AuthorizedAccount))
		status := "已授权（固定密码管理）"
		if info.AuthorizedAt > 0 {
			status += "，授权于 " + time.Unix(info.AuthorizedAt, 0).Format("2006-01-02 15:04")
		}
		if info.AuthzSyncedAt > 0 {
			status += "，最近确认 " + time.Unix(info.AuthzSyncedAt, 0).Format("2006-01-02 15:04")
		}
		lines = append(lines, fmt.Sprintf("%s: %s", padCell("授权状态", 13), status))
		return lines
	}
	status := "未授权"
	if info.LoggedIn {
		status += "（本机已登录，登录与授权互斥）"
	}
	if info.AuthzSyncedAt > 0 {
		status += "，最近确认 " + time.Unix(info.AuthzSyncedAt, 0).Format("2006-01-02 15:04")
	}
	lines = append(lines, fmt.Sprintf("%s: %s", padCell("授权状态", 13), status))
	return lines
}

func printAccountStatus(info accountStatusInfo) {
	for _, line := range formatAccountStatusLines(info) {
		fmt.Println(line)
	}
}

// renderReadStatusAccount returns the masked account/authorization snapshot as JSON for the root link
// daemon's read IPC (`vialync status` unelevated on a root-managed Linux host). It is safe to expose to an
// identified local caller because emails are already masked.
func renderReadStatusAccount() (string, error) {
	info := maskedAccountStatusInfo(collectAccountStatusInfo())
	data, err := json.Marshal(info)
	if err != nil {
		return "", err
	}
	return string(data), nil
}
