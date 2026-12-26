package main

import (
	"errors"
	"fmt"
	"testing"
)

func TestAccountAuthErrorCode(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "missing", err: errNotLoggedIn, want: "missing"},
		{name: "wrapped missing", err: fmt.Errorf("devices: %w", errNotLoggedIn), want: "missing"},
		{name: "token rejected", err: errTokenRejected, want: "token_rejected"},
		{name: "wrapped token rejected", err: fmt.Errorf("devices: %w", errTokenRejected), want: "token_rejected"},
		{name: "network failure", err: errors.New("dial timeout"), want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := accountAuthErrorCode(tt.err); got != tt.want {
				t.Fatalf("accountAuthErrorCode() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestDelegatedAuthFailurePrefersStructuredReply(t *testing.T) {
	rep := ipcReply{AuthError: "token_rejected"}
	if got := delegatedAuthFailure(rep, errors.New("login failed")); got != "token_rejected" {
		t.Fatalf("got %q, want token_rejected", got)
	}
	rep.AuthError = "missing"
	if got := delegatedAuthFailure(rep, errTokenRejected); got != "missing" {
		t.Fatalf("structured missing must win over fallback text, got %q", got)
	}
}

func TestDelegatedAuthFailureLegacyText(t *testing.T) {
	tests := []struct {
		name string
		msg  string
		want string
	}{
		{name: "expired Chinese", msg: "您必须登录后才能获取设备列表：登录状态无效：invalid or expired token", want: "token_rejected"},
		{name: "invalid English", msg: "invalid token", want: "token_rejected"},
		{name: "missing Chinese", msg: "您必须登录后才能获取设备列表", want: "missing"},
		{name: "missing English", msg: "not logged in", want: "missing"},
		// The old implementation treated every message containing 登录 as "never logged in".
		{name: "unrelated login service error", msg: "登录服务暂时不可用：dial timeout", want: ""},
		{name: "network error", msg: "连接控制平面失败：timeout", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := delegatedAuthFailure(ipcReply{}, errors.New(tt.msg)); got != tt.want {
				t.Fatalf("delegatedAuthFailure(%q) = %q, want %q", tt.msg, got, tt.want)
			}
		})
	}
}
