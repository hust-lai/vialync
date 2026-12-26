// diag: phone-side connectivity diagnostic for the vialync control plane.
// Built with CGO for android (same resolver path as the gomobile app) and pushed
// to /data/local/tmp to run via adb shell. Temporary — delete after use.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/hust-lai/vialync/core/transport"
)

func step(name string, f func() error) {
	start := time.Now()
	err := f()
	status := "OK"
	if err != nil {
		status = fmt.Sprintf("FAIL: %v", err)
	}
	fmt.Printf("%-30s %9s  %s\n", name, time.Since(start).Round(time.Millisecond), status)
}

func main() {
	host := "vialync.cn"
	if len(os.Args) > 1 {
		host = os.Args[1]
	}
	fmt.Println("host:", host)
	tlsConf := transport.GenerateClientTLSConfig()

	step("dns LookupHost", func() error {
		addrs, err := net.LookupHost(host)
		fmt.Println("    addrs:", addrs)
		return err
	})
	step("tcp connect :4242", func() error {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, "4242"), 5*time.Second)
		if err == nil {
			c.Close()
		}
		return err
	})
	step("tcp connect :443", func() error {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(host, "443"), 5*time.Second)
		if err == nil {
			c.Close()
		}
		return err
	})
	step("quic Dial :4242", func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		c, err := transport.Dial(ctx, net.JoinHostPort(host, "4242"), tlsConf)
		if err == nil {
			c.Close()
		}
		return err
	})
	step("quic Dial :443", func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		c, err := transport.Dial(ctx, net.JoinHostPort(host, "443"), tlsConf)
		if err == nil {
			c.Close()
		}
		return err
	})
	step("tcp-control :4242", func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		c, err := transport.DialTCPControl(ctx, net.JoinHostPort(host, "4242"))
		if err == nil {
			c.Close()
		}
		return err
	})
	step("tcp-control :443", func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		c, err := transport.DialTCPControl(ctx, net.JoinHostPort(host, "443"))
		if err == nil {
			c.Close()
		}
		return err
	})
	step("DialControlPlane (app path, 20s)", func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		c, err := transport.DialControlPlane(ctx, net.JoinHostPort(host, "4242"), tlsConf)
		if err == nil {
			c.Close()
		}
		return err
	})
	fmt.Println("done")
}
