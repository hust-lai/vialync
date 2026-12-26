package main

import (
	"io"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/hust-lai/vialync/core/config"
)

func TestSSHDAddrFromConfig(t *testing.T) {
	if got := sshdAddrFromConfig(nil); got != defaultSSHDAddr {
		t.Fatalf("nil config: got %q want %q", got, defaultSSHDAddr)
	}
	if got := sshdAddrFromConfig(&config.Config{}); got != defaultSSHDAddr {
		t.Fatalf("empty config: got %q want %q", got, defaultSSHDAddr)
	}
	cfg := &config.Config{SSHDAddr: " 127.0.0.1:2222 "}
	if got := sshdAddrFromConfig(cfg); got != "127.0.0.1:2222" {
		t.Fatalf("custom config: got %q want %q", got, "127.0.0.1:2222")
	}
}

func TestProbeSSHD(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	if err := probeSSHD(addr); err != nil {
		t.Fatalf("listening address should probe OK: %v", err)
	}
	_ = ln.Close()
	if err := probeSSHD(addr); err == nil {
		t.Fatal("closed address should fail to probe")
	}
}

func TestDescribeTunnelFirstByteError(t *testing.T) {
	for _, err := range []error{io.EOF, io.ErrUnexpectedEOF} {
		got := describeTunnelFirstByteError(err)
		if !strings.Contains(got.Error(), "SSH 服务") {
			t.Fatalf("%v should be diagnosed as a missing SSH server, got %q", err, got.Error())
		}
	}

	timeout := describeTunnelFirstByteError(os.ErrDeadlineExceeded)
	if !strings.Contains(timeout.Error(), "未发送任何数据") {
		t.Fatalf("timeout should keep the network diagnosis, got %q", timeout.Error())
	}
}
