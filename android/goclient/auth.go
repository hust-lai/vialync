// auth.go: account login / token persistence (AUTH_SCRAM_* / AUTH_LOGIN grace fallback / AUTH_TOKEN /
// AUTH_REGISTER wire flows).
package goclient

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/hust-lai/vialync/agent/clientcore"
	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/transport"
	"github.com/hust-lai/vialync/core/wire"

	pb "github.com/hust-lai/vialync/core/proto"
)

// errNotLoggedIn is the sentinel for "no token yet / token expired" so the UI can route to the
// login screen instead of showing a generic error.
var errNotLoggedIn = errors.New("not logged in")

// ErrNotLoggedIn reports whether err is the "needs (re)login" condition.
func ErrNotLoggedIn(err error) bool { return errors.Is(err, errNotLoggedIn) }

// Login signs in an account and persists the token. createAccount=true creates the account first
// (AUTH_REGISTER) and then logs in. The parameter is deliberately not named "register": gobind
// pastes parameter names into generated C, where "register" is a keyword and breaks the NDK build.
func (c *Client) Login(email, password string, createAccount bool) error {
	if email == "" || password == "" {
		return fmt.Errorf("email and password are required")
	}
	// ANDROID-P1-06: a new login starts a new account generation. Work that began under the previous
	// account (a late forward/upload) is fenced off and cannot inherit this token.
	c.mu.Lock()
	if c.loggingOut {
		c.mu.Unlock()
		return errAccountChanged
	}
	c.epoch++
	c.keyExpiry = make(map[string]int64)
	c.keyFetches = make(map[string]*keyFetch)
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	c.mu.Lock()
	addr := c.cfg.ControlPlane
	c.mu.Unlock()
	if addr == "" {
		return fmt.Errorf("no control-plane address configured")
	}

	if createAccount {
		// Register on its own connection: the CP may append an AUTH_LOGIN_ACK frame after the register ACK
		// (auto sign-in), which must not be mistaken for a SCRAM challenge on the login exchange below.
		regConn, err := transport.DialControlPlane(ctx, addr, transport.GenerateClientTLSConfig())
		if err != nil {
			return fmt.Errorf("connect to control plane: %w", err)
		}
		if err := writeRead(ctx, regConn, pb.MessageType_AUTH_REGISTER, &pb.AuthRegister{Email: email, Password: password}, func(env *pb.Envelope) error {
			var ack pb.AuthRegisterAck
			if err := proto.Unmarshal(env.Payload, &ack); err != nil {
				return fmt.Errorf("unmarshal register ack: %w", err)
			}
			if !ack.Success {
				return fmt.Errorf("register failed: %s", ack.Error)
			}
			return nil
		}); err != nil {
			regConn.Close()
			return err
		}
		regConn.Close()
	}

	conn, err := transport.DialControlPlane(ctx, addr, transport.GenerateClientTLSConfig())
	if err != nil {
		return fmt.Errorf("connect to control plane: %w", err)
	}
	defer conn.Close()

	token, ackEmail, err := scramLogin(ctx, conn, email, password)
	if err != nil {
		return err
	}
	if token == "" {
		return fmt.Errorf("login failed: empty token")
	}
	return c.updateConfig(func(cfg *config.Config) error {
		cfg.Token = token
		if ackEmail != "" {
			cfg.Email = ackEmail
		} else {
			cfg.Email = email
		}
		return nil
	})
}

// scramLogin performs the account SCRAM-SHA-256 exchange (PRIVATE-P1-05 B4). The plaintext password stays
// local; the returned ServerSignature is verified before the token is accepted.
func scramLogin(ctx context.Context, conn *transport.SecureConn, email, password string) (token, ackEmail string, err error) {
	// SCRAM binds the username into the transcript; the CP looks users up by canonical lowercase email, so a
	// mixed-case input must be normalized here or the derived proof will not match.
	email = strings.ToLower(strings.TrimSpace(email))
	clientNonce := make([]byte, 18)
	if _, err := rand.Read(clientNonce); err != nil {
		return "", "", fmt.Errorf("generate SCRAM nonce: %w", err)
	}
	var ch pb.AuthScramChallenge
	legacy := false
	if err := writeRead(ctx, conn, pb.MessageType_AUTH_SCRAM_INIT, &pb.AuthScramInit{
		Email: email, ClientNonce: clientNonce,
	}, func(env *pb.Envelope) error {
		if env.Type != pb.MessageType_AUTH_SCRAM_CHALLENGE {
			return fmt.Errorf("unexpected SCRAM challenge reply: %s", env.Type)
		}
		if err := proto.Unmarshal(env.Payload, &ch); err != nil {
			return fmt.Errorf("unmarshal SCRAM challenge: %w", err)
		}
		if !ch.Success {
			// Only the explicit legacy-bcrypt signal permits the plaintext AUTH_LOGIN upgrade. Rate limits,
			// locks, internal errors and legacy-off deployments must not send the password.
			legacy = shouldUseLegacyBcryptLogin(&ch)
		}
		return nil
	}); err != nil {
		return "", "", err
	}
	if legacy {
		return legacyLogin(ctx, conn, email, password)
	}
	if !ch.Success {
		return "", "", fmt.Errorf("login failed: %s", ch.Error)
	}

	clientFinal, proof, serverSig, err := clientcore.AccountSCRAMExchange(email, password, ch.Salt, ch.Iterations, clientNonce, ch.ServerNonce)
	if err != nil {
		return "", "", fmt.Errorf("SCRAM exchange: %w", err)
	}
	var ack pb.AuthScramAck
	if err := writeRead(ctx, conn, pb.MessageType_AUTH_SCRAM_PROVE, &pb.AuthScramProve{
		Email: email, ClientFinalWithoutProof: clientFinal, Proof: proof,
	}, func(env *pb.Envelope) error {
		if env.Type != pb.MessageType_AUTH_SCRAM_ACK {
			return fmt.Errorf("unexpected SCRAM ack reply: %s", env.Type)
		}
		if err := proto.Unmarshal(env.Payload, &ack); err != nil {
			return fmt.Errorf("unmarshal SCRAM ack: %w", err)
		}
		if !ack.Success {
			return fmt.Errorf("login failed: %s", ack.Error)
		}
		return nil
	}); err != nil {
		return "", "", err
	}
	if !clientcore.VerifyAccountSCRAMServerSignature(ack.ServerSignature, serverSig) {
		return "", "", fmt.Errorf("login failed: server SCRAM signature verification failed")
	}
	return ack.Token, ack.Email, nil
}

// shouldUseLegacyBcryptLogin is the Android downgrade gate. Only a failed challenge with the explicit
// structured grace-upgrade flag permits AUTH_LOGIN; error strings are never used as permission.
func shouldUseLegacyBcryptLogin(ch *pb.AuthScramChallenge) bool {
	return ch != nil && !ch.GetSuccess() && ch.GetLegacyBcrypt()
}

// legacyLogin is the pre-SCRAM AUTH_LOGIN exchange, used only for the grace-mode upgrade of bcrypt
// accounts. It is unreachable once the CP refuses AUTH_LOGIN.
func legacyLogin(ctx context.Context, conn *transport.SecureConn, email, password string) (string, string, error) {
	var token, ackEmail string
	if err := writeRead(ctx, conn, pb.MessageType_AUTH_LOGIN, &pb.AuthLogin{Email: email, Password: password}, func(env *pb.Envelope) error {
		var ack pb.AuthLoginAck
		if err := proto.Unmarshal(env.Payload, &ack); err != nil {
			return fmt.Errorf("unmarshal login ack: %w", err)
		}
		if !ack.Success {
			return fmt.Errorf("login failed: %s", ack.Error)
		}
		token, ackEmail = ack.Token, ack.Email
		return nil
	}); err != nil {
		return "", "", err
	}
	return token, ackEmail, nil
}

// LoginToken adopts an externally obtained token (reserved for future flows).
func (c *Client) LoginToken(token string) error {
	if token == "" {
		return fmt.Errorf("token must not be empty")
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	conn, err := c.dialCPUnauthed(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := authenticateConn(ctx, conn, token); err != nil {
		return err
	}
	return c.updateConfig(func(cfg *config.Config) error {
		cfg.Token = token
		return nil
	})
}

// Logout stops every forward and data session, revokes the server-side token (best effort, mirroring
// the CLI), and then clears the persisted account state locally.
//
// ANDROID-P1-06: an offline logout still completes; the returned error then only reports that the
// server-side token could not be revoked (the UI must tell the user rather than claim a full logout).
func (c *Client) Logout() error {
	r := c.LogoutDetailed()
	if !r.RemoteRevoked && r.RemoteError != "" {
		return fmt.Errorf("本地已退出，但服务器令牌撤销失败：%s", r.RemoteError)
	}
	return nil
}

// revokeServerToken asks the CP to invalidate token immediately (AUTH_LOGOUT is pre-auth: the
// token travels in the payload, no AUTH_TOKEN round needed). Bounded timeout; the caller clears
// local state regardless of the result and reports the failure.
func (c *Client) revokeServerToken(addr, token string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	conn, err := transport.DialControlPlane(ctx, addr, transport.GenerateClientTLSConfig())
	if err != nil {
		return fmt.Errorf("connect to control plane: %w", err)
	}
	defer conn.Close()
	if err := wire.WriteMessage(conn, wire.NewEnvelope(pb.MessageType_AUTH_LOGOUT, &pb.AuthLogout{Token: token})); err != nil {
		return fmt.Errorf("send AUTH_LOGOUT: %w", err)
	}
	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		return fmt.Errorf("read AUTH_LOGOUT ack: %w", err)
	}
	var ack pb.AuthLogoutAck
	if err := proto.Unmarshal(env.Payload, &ack); err != nil {
		return fmt.Errorf("unmarshal AUTH_LOGOUT ack: %w", err)
	}
	if !ack.Success {
		return fmt.Errorf("server rejected logout: %s", ack.Error)
	}
	return nil
}

// IsLoggedIn reports whether a token is persisted. The token is actually validated on the next
// Control-Plane round (ListDevices etc.); use CheckToken to force a validation now.
func (c *Client) IsLoggedIn() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.Token != ""
}

// Email returns the persisted login email ("" when logged out).
func (c *Client) Email() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.Email
}

// CheckToken validates the persisted token against the Control Plane.
func (c *Client) CheckToken() error {
	c.mu.Lock()
	token := c.cfg.Token
	c.mu.Unlock()
	if token == "" {
		return errNotLoggedIn
	}
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	conn, err := c.dialCPUnauthed(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return authenticateConn(ctx, conn, token)
}

// SetControlPlane overrides the Control-Plane address (official default or self-hosted) and
// persists it. Empty restores the default.
func (c *Client) SetControlPlane(addr string) error {
	if addr != "" {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("invalid control-plane address %q (want host:port)", addr)
		}
	}
	return c.updateConfig(func(cfg *config.Config) error {
		if addr == "" {
			cfg.ControlPlane = config.Default().ControlPlane
		} else {
			cfg.ControlPlane = addr
		}
		return nil
	})
}

// ControlPlane returns the current Control-Plane address.
func (c *Client) ControlPlane() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.ControlPlane
}

// dialCPUnauthed connects to the Control Plane without the AUTH_TOKEN round (login/token-check
// flows manage their own auth on the connection).
func (c *Client) dialCPUnauthed(ctx context.Context) (*transport.SecureConn, error) {
	c.mu.Lock()
	addr := c.cfg.ControlPlane
	c.mu.Unlock()
	if addr == "" {
		return nil, fmt.Errorf("no control-plane address configured")
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	return transport.DialControlPlane(ctx, addr, transport.GenerateClientTLSConfig())
}

// authenticateConn performs the AUTH_TOKEN round on an open CP connection.
func authenticateConn(ctx context.Context, conn *transport.SecureConn, token string) error {
	if token == "" {
		return errNotLoggedIn
	}
	return writeRead(ctx, conn, pb.MessageType_AUTH_TOKEN, &pb.AuthToken{Token: token}, func(env *pb.Envelope) error {
		var ack pb.AuthTokenAck
		if err := proto.Unmarshal(env.Payload, &ack); err != nil {
			return fmt.Errorf("unmarshal auth token ack: %w", err)
		}
		if !ack.Success {
			return fmt.Errorf("%w: %s", errNotLoggedIn, ack.Error)
		}
		return nil
	})
}

// writeRead sends one envelope and reads one response envelope, letting handle inspect it.
//
// ANDROID-P1-11: the reply read is bounded by ControlReadTimeout and interrupted when ctx is cancelled —
// including on transports that expose no deadline — so a CP that accepts the request and never answers
// cannot pin the caller (and its goroutine) indefinitely.
func writeRead(ctx context.Context, conn *transport.SecureConn, t pb.MessageType, payload proto.Message, handle func(*pb.Envelope) error) error {
	if err := wire.WriteMessage(conn, wire.NewEnvelope(t, payload)); err != nil {
		return fmt.Errorf("send %s: %w", t.String(), err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	clear := conn.SetReadDeadline(clientcore.ControlReadTimeout)
	defer clear()
	var env pb.Envelope
	if err := wire.ReadMessage(conn, &env); err != nil {
		return fmt.Errorf("read %s ack: %w", t.String(), err)
	}
	return handle(&env)
}

// updateConfig mutates the config under the client lock and persists it.
//
// ANDROID-P1-12: in read-only safe mode (a state file could not be read) writes are refused instead of
// clobbering data the app never successfully loaded. A failed save (ENOSPC, permissions) also flips the
// client into read-only so it stops retrying and the UI can explain why nothing persists.
func (c *Client) updateConfig(apply func(*config.Config) error) error {
	c.mu.Lock()
	if c.readOnly {
		c.mu.Unlock()
		return errReadOnly
	}
	err := apply(c.cfg)
	if err == nil {
		err = c.cfg.Save()
	}
	c.mu.Unlock()
	if err != nil {
		var pathErr *os.PathError
		if errors.As(err, &pathErr) || errors.Is(err, os.ErrPermission) {
			c.noteWriteFailure(err)
		}
	}
	return err
}
