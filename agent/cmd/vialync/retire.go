// retire.go retires the device record that an automatic identity change leaves behind.
//
// An identity change always produces a NEW device code, so the old code's record stays on the account and used
// to require a manual cleanup in the web console. The agent knows both codes (identity-change.json) and is
// already logged in when it auto-binds the new code, so it asks the CP to retire the old record. The CP decides:
// it only unbinds a record owned by the same account and not currently live. Best-effort: the agent never
// depends on this call.

package main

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

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
)

const retireDeviceAPIPath = "/api/v1/devices/retire"

// errConsoleNotConfigured is returned when a self-hosted CP has no console_base_url and the address is not the
// official CP host: deriving an HTTPS origin on port 443 from an arbitrary CP address would be a guess.
var errConsoleNotConfigured = errors.New("未配置控制台地址 (console_base_url)")

// retireOldDevice asks the control plane to unbind the stale device code of a previous identity. The boolean
// reports whether the CP actually retired it (false for its deliberate refusals: not_owned / still_online).
func retireOldDevice(cfg *config.Config, oldID, newID string) (bool, error) {
	if cfg == nil || cfg.Token == "" {
		return false, errors.New("not logged in")
	}
	base, err := retireConsoleBaseURL(cfg.ConsoleBaseURL, cfg.ControlPlane)
	if err != nil {
		return false, err
	}
	payload, err := json.Marshal(map[string]any{
		"version":       1,
		"old_device_id": oldID,
		"new_device_id": newID,
	})
	if err != nil {
		return false, err
	}
	req, err := http.NewRequest(http.MethodPost, base+retireDeviceAPIPath, bytes.NewReader(payload))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	client := &http.Client{
		Timeout: 10 * time.Second,
		// The API never redirects; following one would land on an HTML page or another origin.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))

	switch resp.StatusCode {
	case http.StatusOK:
		var doc struct {
			Retired bool   `json:"retired"`
			Reason  string `json:"reason"`
		}
		if err := json.Unmarshal(body, &doc); err != nil {
			return false, fmt.Errorf("控制服务器返回了无法识别的响应")
		}
		if !doc.Retired {
			// not_owned / still_online are normal answers: the CP deliberately keeps the record.
			log.Debug("old device code not retired", zap.String("old", oldID), zap.String("reason", doc.Reason))
		}
		return doc.Retired, nil
	case http.StatusUnauthorized:
		return false, errors.New("登录状态已过期")
	case http.StatusForbidden:
		return false, errors.New("控制服务器拒绝了退休请求")
	default:
		return false, fmt.Errorf("控制服务器返回 HTTP %d", resp.StatusCode)
	}
}

// retireConsoleBaseURL resolves the web console origin: the explicit console_base_url, else the official CP
// host over HTTPS. A self-hosted CP without console_base_url fails closed instead of guessing a port.
func retireConsoleBaseURL(configured, controlPlane string) (string, error) {
	if strings.TrimSpace(configured) != "" {
		return normalizeRetireURL(configured)
	}
	host, _, err := net.SplitHostPort(controlPlane)
	if err != nil {
		host = controlPlane
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", errConsoleNotConfigured
	}
	officialHost, _, err := net.SplitHostPort(config.Default().ControlPlane)
	if err != nil {
		officialHost = config.Default().ControlPlane
	}
	if !strings.EqualFold(host, officialHost) {
		return "", errConsoleNotConfigured
	}
	return "https://" + host, nil
}

// normalizeRetireURL enforces scheme/host rules: production must be HTTPS, plain HTTP is allowed only for
// loopback development, and credentials/query/fragment are rejected.
func normalizeRetireURL(raw string) (string, error) {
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
	if u.Scheme == "http" && !retireLoopbackHost(u.Hostname()) {
		return "", fmt.Errorf("console_base_url may use http only for loopback development")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func retireLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
