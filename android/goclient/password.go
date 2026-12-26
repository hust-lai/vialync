// password.go: account password change through the control-plane console API.
//
// ANDROID-P2-14 / ANDROID-P3-03: the client uses the versioned JSON endpoint
// POST {console_base_url}/api/v1/account/password with the current password. The token is not
// sufficient proof of identity, success bumps pwdver (all old tokens die), and the response tells
// the caller to log in again. There is no fallback to the old form endpoint: an old CP without this
// API must be upgraded.
package goclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hust-lai/vialync/core/config"
)

const passwordAPIPath = "/api/v1/account/password"

// ErrConsoleNotConfigured is returned when a self-hosted CP has no console_base_url; deriving an
// HTTPS origin on port 443 from the Control-Plane host would be a guess.
var ErrConsoleNotConfigured = errors.New("未配置控制台地址 (console_base_url)")

// ChangePassword asks the CP to change the password after verifying oldPassword. The boolean
// result reports that the CP invalidated the caller's token, so the app must log in again.
func (c *Client) ChangePassword(oldPassword, newPassword string) (bool, error) {
	if strings.TrimSpace(newPassword) == "" {
		return false, fmt.Errorf("password must not be empty")
	}
	c.mu.Lock()
	token := c.cfg.Token
	controlPlane := c.cfg.ControlPlane
	console := c.cfg.ConsoleBaseURL
	c.mu.Unlock()
	if token == "" {
		return false, errNotLoggedIn
	}
	base, err := resolveConsoleBaseURL(console, controlPlane)
	if err != nil {
		return false, err
	}

	payload, err := json.Marshal(map[string]any{
		"version":      1,
		"old_password": oldPassword,
		"new_password": newPassword,
	})
	if err != nil {
		return false, err
	}
	req, err := http.NewRequest(http.MethodPost, base+passwordAPIPath, bytes.NewReader(payload))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	client := &http.Client{
		Timeout: 20 * time.Second,
		// The API never redirects; following one would land on an HTML page or another origin.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))

	switch resp.StatusCode {
	case http.StatusOK:
		var doc struct {
			OK             bool `json:"ok"`
			ReauthRequired bool `json:"reauth_required"`
		}
		if err := json.Unmarshal(body, &doc); err != nil || !doc.OK {
			return false, fmt.Errorf("控制服务器返回了无法识别的响应")
		}
		return doc.ReauthRequired, nil
	case http.StatusUnauthorized:
		return false, errNotLoggedIn
	case http.StatusForbidden:
		var doc struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &doc)
		if doc.Error == "invalid_old_password" {
			return false, fmt.Errorf("当前密码不正确")
		}
		return false, fmt.Errorf("控制服务器拒绝了改密请求")
	case http.StatusTooManyRequests:
		return false, fmt.Errorf("尝试次数过多，请稍后再试")
	case http.StatusBadRequest:
		var doc struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &doc)
		if doc.Error == "weak_password" {
			return false, fmt.Errorf("新密码不符合要求（至少 8 位）")
		}
		return false, fmt.Errorf("控制服务器拒绝了改密请求")
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusGone:
		return false, fmt.Errorf("控制服务器版本过旧，请升级后再修改密码")
	case http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable:
		return false, fmt.Errorf("控制服务器暂时不可用，请稍后重试")
	}
	return false, fmt.Errorf("unexpected control-plane response: %d", resp.StatusCode)
}

// SetConsoleBaseURL persists an explicit console origin. Empty clears it (official CP derivation).
func (c *Client) SetConsoleBaseURL(raw string) error {
	normalized := ""
	if strings.TrimSpace(raw) != "" {
		var err error
		normalized, err = normalizeConsoleBaseURL(raw)
		if err != nil {
			return err
		}
	}
	return c.updateConfig(func(cfg *config.Config) error {
		cfg.ConsoleBaseURL = normalized
		return nil
	})
}

// ConsoleBaseURL returns the configured console origin ("" when derived from the official CP).
func (c *Client) ConsoleBaseURL() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.ConsoleBaseURL
}

// resolveConsoleBaseURL uses the explicit setting, else derives only for the official CP.
func resolveConsoleBaseURL(configured, controlPlane string) (string, error) {
	if strings.TrimSpace(configured) != "" {
		return normalizeConsoleBaseURL(configured)
	}
	host, _, err := net.SplitHostPort(controlPlane)
	if err != nil {
		host = controlPlane
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", ErrConsoleNotConfigured
	}
	officialHost, _, err := net.SplitHostPort(config.Default().ControlPlane)
	if err != nil {
		officialHost = config.Default().ControlPlane
	}
	if !strings.EqualFold(host, officialHost) {
		return "", ErrConsoleNotConfigured
	}
	return "https://" + host, nil
}

// normalizeConsoleBaseURL enforces scheme/host/port/base-path rules: production must be HTTPS,
// plain HTTP is allowed only for loopback development, and credentials/query/fragment are rejected.
func normalizeConsoleBaseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid console_base_url: %w", err)
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return "", fmt.Errorf("console_base_url must use https (http only for loopback)")
	}
	if u.Host == "" || u.User != nil {
		return "", fmt.Errorf("console_base_url must contain a host and no credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("console_base_url must not contain a query or fragment")
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		return "", fmt.Errorf("console_base_url may use http only for loopback development")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
