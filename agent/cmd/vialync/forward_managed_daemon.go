package main

// forward_managed_daemon.go implements the background maintenance of persistent ("managed") port
// forwards inside the connection-reuse daemon (link).
//
// Design: while this machine holds an account login, the daemon keeps a fixed local listener for every enabled
// `forward_rules` entry and reconciles it against the on-disk config on a short ticker, so `vialync forward
// add/rm` take effect without restarting the daemon. Logged out, no listener is bound at all (the rules stay in
// the config and are bound again after login — see reconcile). Each accepted connection opens a FORWARD substream
// on the device's reused main connection (the same relay-fast mux path `vialync ssh` uses), so a handful of
// managed forwards to the same device share one main connection. A device that is offline or whose rule is removed
// simply has its listener closed; the daemon re-ensures it on the next tick when the device is reachable again.

import (
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"go.uber.org/zap"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/log"
)

// managedForwardReconcileInterval is how often the daemon re-reads forward_rules and re-syncs listeners.
const managedForwardReconcileInterval = 5 * time.Second

// forwardManager owns the managed-forward listeners for one link daemon process.
type forwardManager struct {
	d    *daemon
	mu   sync.Mutex
	lstn map[string]*managedFwdListener // key = device ID
	// paused records that the listeners are deliberately down because this machine has no account login. It only
	// exists to log the pause/resume transition once instead of on every 5s reconcile tick.
	paused bool
	done   chan struct{}
	wg     sync.WaitGroup

	activeMu sync.Mutex
	active   map[net.Conn]struct{} // in-flight forwarded local connections, force-closed on stop
}

// managedFwdListener binds one local port and, per accepted connection, forwards to a device's SSH.
type managedFwdListener struct {
	deviceID string
	rule     config.ForwardRule
	ln       net.Listener
}

// startManagedForwards launches the reconcile loop on the daemon. It replaces any previous manager.
func (d *daemon) startManagedForwards() {
	d.stopManagedForwards()
	m := &forwardManager{d: d, lstn: map[string]*managedFwdListener{}, done: make(chan struct{}), active: map[net.Conn]struct{}{}}
	d.managedFwd = m
	m.wg.Add(1)
	go m.loop()
}

// stopManagedForwards closes every managed listener and stops the reconcile loop (idempotent).
func (d *daemon) stopManagedForwards() {
	if d.managedFwd == nil {
		return
	}
	m := d.managedFwd
	d.managedFwd = nil
	select {
	case <-m.done:
	default:
		close(m.done)
	}
	m.mu.Lock()
	for id, l := range m.lstn {
		_ = l.ln.Close()
		delete(m.lstn, id)
	}
	m.mu.Unlock()
	// Force-close in-flight forwarded connections so their goroutines' io.Copy unblocks and they can
	// drain (otherwise a stuck idle tunnel would block the daemon stop's Wait below).
	m.activeMu.Lock()
	for c := range m.active {
		_ = c.Close()
	}
	m.active = map[net.Conn]struct{}{}
	m.activeMu.Unlock()
	m.wg.Wait()
}

// loop reconciles the managed listeners against the on-disk rules on a ticker.
func (m *forwardManager) loop() {
	defer m.wg.Done()
	m.reconcile() // prime immediately
	t := time.NewTicker(managedForwardReconcileInterval)
	defer t.Stop()
	for {
		select {
		case <-m.done:
			return
		case <-t.C:
			m.reconcile()
		}
	}
}

// reconcile builds the set of listeners the config asks for and closes those that no longer belong.
func (m *forwardManager) reconcile() {
	cfg, err := config.Load()
	if err != nil {
		log.Warn("managed forward: cannot load config, skipping reconcile", zap.Error(err))
		return
	}

	// Logged out (no account token): a managed forward cannot carry anything — the reused main connection's
	// account session is refused by the Control Plane with "未登录" — so the listeners must not stay bound. A
	// bound-but-dead listener is worse than none: it occupies the local port and still completes the TCP
	// handshake, so a client (XShell, ssh) connects and then hangs until it times out, which reads as "the port
	// works but the tunnel is broken". Closing them makes the failure immediate and obvious, and matches what
	// `vialync forward list` now shows (nothing).
	//
	// The rules are NOT dropped: they stay in the config exactly as they are and are bound again on the first
	// reconcile after `vialync login` restores the token, so a logout/login round-trip is lossless. accountLoggedIn
	// is accurate here because the daemon runs as root/SYSTEM and reads the machine config directly (unlike the CLI
	// in the delegated path, where cfg.Token is empty by construction — see loadForwardConfig).
	loggedIn := accountLoggedIn(cfg)

	wanted := map[string]config.ForwardRule{}
	if loggedIn {
		for _, r := range cfg.ForwardRules {
			if r.Enabled && r.LocalPort > 0 {
				wanted[r.Device] = r
			}
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Log the pause/resume transition once, not on every tick.
	if loggedIn == m.paused {
		m.paused = !loggedIn
		if !loggedIn {
			log.Info("managed forward: pausing all managed forwards until login (rules kept in config)")
		} else {
			log.Info("managed forward: account login restored, resuming managed forwards")
		}
	}

	// Close listeners for rules that were removed/disabled, and (re)start ones for new/changed rules.
	for id, l := range m.lstn {
		rule, keep := wanted[id]
		if !keep || rule.LocalPort != l.rule.LocalPort {
			_ = l.ln.Close()
			delete(m.lstn, id)
			log.Info("managed forward: closed listener", zap.String("device", id), zap.Uint32("port", uint32(l.rule.LocalPort)))
		}
	}
	for id, rule := range wanted {
		if _, ok := m.lstn[id]; ok {
			continue
		}
		ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(rule.LocalPort))
		if err != nil {
			// Port taken (e.g. by another service, or the daemon restarted between config write and bind).
			log.Warn("managed forward: cannot bind local port", zap.String("device", id),
				zap.Int("port", rule.LocalPort), zap.Error(err))
			continue // retried on the next reconcile
		}
		l := &managedFwdListener{deviceID: id, rule: rule, ln: ln}
		m.lstn[id] = l
		log.Info("managed forward: listening", zap.String("device", id),
			zap.String("addr", ln.Addr().String()), zap.String("remote", rule.Remote))
		m.wg.Add(1)
		go m.acceptLoop(l)
	}
}

// acceptLoop accepts connections on a managed listener and forwards each to the device in a goroutine.
func (m *forwardManager) acceptLoop(l *managedFwdListener) {
	defer m.wg.Done()
	for {
		c, err := l.ln.Accept()
		if err != nil {
			return // listener closed (rule removed / daemon stopping)
		}
		m.wg.Add(1)
		go m.serve(l, c)
	}
}

// serve forwards a single accepted local connection to the device's SSH over an independent tunnel.
func (m *forwardManager) serve(l *managedFwdListener, local net.Conn) {
	defer m.wg.Done()
	defer local.Close()

	// Track as in-flight so a daemon stop can force-close it (see stopManagedForwards).
	m.activeMu.Lock()
	m.active[local] = struct{}{}
	m.activeMu.Unlock()
	defer func() {
		m.activeMu.Lock()
		delete(m.active, local)
		m.activeMu.Unlock()
	}()

	// Reload the live config before inspecting the snapshot: the link daemon caches cfg once at startup, so
	// its in-memory Token/DeviceKey may predate the user's login or the Access Key that `vialync ssh` just
	// persisted for this authorized device. Refreshing here makes the CP auto-fetch below actually work — the
	// kernel paths (`vialync ssh` in a fresh process, and getMaster) always use the on-disk config, so without
	// this reload a *stale* snapshot token made fetchAccessKeyFromCP bail (empty token) and the forwarded
	// connection dropped right after TCP accept. Same refresh getMaster does before building a main connection.
	m.d.reloadCfg()
	accessKey := m.d.cfg.DeviceKey(l.deviceID)
	if accessKey == "" {
		// No cached key in the daemon's config snapshot (e.g. the daemon started before the key was saved, or a
		// manually-bound device's key was never persisted locally). The device is still an authorized device of
		// the logged-in account, so fetch its key from the Control Plane — exactly like `vialync ssh` does — and
		// persist it so later forwards skip the CP round-trip.
		if k := fetchAccessKeyFromCP(context.Background(), m.d.cfg, l.deviceID); k != "" {
			accessKey = k
		}
	}
	// Still empty is fine: the device's root may have AUTHORIZED this account, in which case the CP admits the
	// session with no credential (see handleSessionRequest), and openStream → getMaster resolves/attempts with an
	// empty Key. Do not drop the connection just because no Key is cached locally.
	remote := l.rule.Remote
	if remote == "" {
		remote = forwardDefaultRemote
	}
	// Open a forward substream on the device's MAIN connection (the same relay-fast mux path `vialync ssh`
	// uses) and bridge bytes with the local XShell connection. This is more reliable than opening an
	// independent tunnel per connection and shares one main connection per device.
	pipe, _, err := m.d.openStream(l.deviceID, accessKey, "forward", remote, "")
	if err != nil {
		log.Warn("managed forward: open forward stream failed", zap.String("device", l.deviceID),
			zap.String("port", l.ln.Addr().String()), zap.Error(err))
		return
	}
	defer pipe.Close()
	done := make(chan struct{}, 2)
	go func() { io.Copy(pipe, local); done <- struct{}{} }()
	go func() { io.Copy(local, pipe); done <- struct{}{} }()
	<-done
}
