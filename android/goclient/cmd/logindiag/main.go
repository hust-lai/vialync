// logindiag: controller-side login diagnostic. Uses the exact code path the Android app uses
// (transport.DialControlPlane + wire + proto AUTH_LOGIN) against a live Control Plane, so a failure
// here reproduces the app's login failure on the desktop. Temporary — delete after use.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/hust-lai/vialync/core/proto"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"
)

func main() {
	addr := "vialync.cn:4242"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	// Bogus credentials: a healthy CP answers AUTH_LOGIN_ACK{success=false, error="..."} instead of
	// dropping the connection, which is all we need to prove the protocol round-trips.
	email := "diag-nonexistent@example.invalid"
	pw := "definitely-wrong-password"
	if len(os.Args) > 3 {
		email, pw = os.Args[2], os.Args[3]
	}
	fmt.Printf("addr=%s email=%s\n", addr, email)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	start := time.Now()
	conn, err := transport.DialControlPlane(ctx, addr, transport.GenerateClientTLSConfig())
	if err != nil {
		fmt.Printf("DIAL FAILED after %v:\n  %v\n", time.Since(start).Round(time.Millisecond), err)
		os.Exit(1)
	}
	defer conn.Close()
	fmt.Printf("DIAL OK in %v\n", time.Since(start).Round(time.Millisecond))

	start = time.Now()
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_AUTH_LOGIN, &pb.AuthLogin{Email: email, Password: pw})); err != nil {
		fmt.Printf("AUTH_LOGIN WRITE FAILED after %v: %v\n", time.Since(start).Round(time.Millisecond), err)
		os.Exit(1)
	}
	var resp pb.Envelope
	if err := wire.ReadMessage(conn, &resp); err != nil {
		fmt.Printf("AUTH_LOGIN READ FAILED after %v: %v\n", time.Since(start).Round(time.Millisecond), err)
		os.Exit(1)
	}
	fmt.Printf("AUTH_LOGIN reply type=%s in %v\n", resp.Type, time.Since(start).Round(time.Millisecond))
	if resp.Type != pb.MessageType_AUTH_LOGIN_ACK {
		fmt.Printf("UNEXPECTED reply type (want AUTH_LOGIN_ACK): %s\n", resp.Type)
		os.Exit(1)
	}
	var ack pb.AuthLoginAck
	if err := proto.Unmarshal(resp.Payload, &ack); err != nil {
		fmt.Printf("UNMARSHAL FAILED: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("AUTH_LOGIN_ACK success=%v error=%q email=%q tokenLen=%d\n", ack.Success, ack.Error, ack.Email, len(ack.Token))
}
