//go:build linux

// login_sessions_linux.go is the single source of truth for logind session discovery used by the
// root agent's tray coordinator and user-context file-worker router.
//
// A successful query and an empty session list are deliberately different: if logind cannot be
// queried, callers must not interpret the error as "every user logged out" and kill trays or close
// file sessions based on stale data. File routing additionally requires a currently active UID;
// a lingering per-user manager session is not a login session.

package agent

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	loginQueryTimeout      = 2 * time.Second
	loginSessionTTL        = 2 * time.Second
	loginManagerClass      = "manager"
	loginManagerEarlyClass = "manager-early"
	loginGreeterClass      = "greeter"
	loginLockScreenCls     = "lock-screen"
)

// LoginSession is the small, stable subset of org.freedesktop.login1.Session used by Vialync.
// It intentionally contains no environment values or secret material.
type LoginSession struct {
	ID      string
	UID     int
	Name    string
	Active  bool
	Class   string
	Type    string
	State   string
	Remote  bool
	Seat    string
	Display string
	Leader  uint32
	VTNr    uint32
	Path    dbus.ObjectPath
}

// OrdinaryUser reports whether this is a real non-root login session rather than logind's
// per-user manager or a greeter/lock-screen surface.
func (s LoginSession) OrdinaryUser() bool {
	if s.UID <= 0 || strings.TrimSpace(s.Name) == "root" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(s.Class)) {
	case loginManagerClass, loginManagerEarlyClass, loginGreeterClass, loginLockScreenCls:
		return false
	}
	return true
}

// Usable reports whether this session may anchor user-context work. Active must be explicit;
// unknown/empty Active is not accepted even when State happens to say "active".
func (s LoginSession) Usable() bool {
	return s.OrdinaryUser() && s.Active
}

// GraphicalCandidate applies the same identity/activity gate. The caller separately verifies
// that one of the user's processes actually carries DISPLAY/WAYLAND_DISPLAY, because logind's
// Type is "unspecified" on some mainstream desktops.
func (s LoginSession) GraphicalCandidate() bool { return s.Usable() }

// loginSessionEntry is the tuple returned by Manager.ListSessions: s(usso).
type loginSessionEntry struct {
	ID   string
	UID  uint32
	Name string
	Seat string
	Path dbus.ObjectPath
}

// LoginSessionCache coalesces rapid file-session lookups. Only successful snapshots are cached;
// a failed refresh leaves the previous snapshot available for diagnostics but callers that need
// a fresh activity decision receive the error instead of assuming the old UID is still active.
type LoginSessionCache struct {
	TTL   time.Duration
	Query func(context.Context) ([]LoginSession, error)
	Now   func() time.Time

	mu       sync.Mutex
	sessions []LoginSession
	fetched  time.Time
}

// NewLoginSessionCache returns an independent cache for callers outside this package. Tests may
// replace Query; production uses the D-Bus/loginctl fallback.
func NewLoginSessionCache() *LoginSessionCache { return &LoginSessionCache{} }

// SharedLoginSessions returns the process-wide cache used by file-worker routing.
func SharedLoginSessions() *LoginSessionCache { return sharedLoginSessions }

var sharedLoginSessions = &LoginSessionCache{}

// Sessions returns a copy of the cached snapshot, refreshing it when stale or forced.
func (c *LoginSessionCache) Sessions(ctx context.Context, force bool) ([]LoginSession, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	ttl := c.TTL
	if ttl <= 0 {
		ttl = loginSessionTTL
	}
	query := c.Query
	if query == nil {
		query = queryLoginSessions
	}
	if !force && !c.fetched.IsZero() && now.Sub(c.fetched) < ttl {
		return cloneLoginSessions(c.sessions), nil
	}
	sessions, err := query(ctx)
	if err != nil {
		return nil, err
	}
	sortLoginSessions(sessions)
	c.sessions = cloneLoginSessions(sessions)
	c.fetched = now
	return cloneLoginSessions(sessions), nil
}

// UIDActive verifies that uid is eligible for file-worker routing under the hybrid rule.
func (c *LoginSessionCache) UIDActive(ctx context.Context, uid int) (bool, error) {
	sessions, err := c.Sessions(ctx, false)
	if err != nil {
		return false, err
	}
	for _, s := range FileWorkerSessions(sessions) {
		if s.UID == uid {
			return true, nil
		}
	}
	return false, nil
}

// IsGraphicalSession distinguishes a local graphical seat or remote graphical login from a
// pure tty/SSH session. Some desktops report Type=unspecified, so a non-tty seat/Display also
// counts; Class=manager/greeter/lock-screen and inactive sessions are excluded by Usable.
func IsGraphicalSession(s LoginSession) bool {
	if !s.Usable() {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(s.Type)) {
	case "wayland", "x11", "mir":
		return true
	case "tty":
		return false
	}
	return s.Seat != "" || strings.TrimSpace(s.Display) != ""
}

// FileWorkerSessions applies the hybrid desktop-first rule. When any active graphical session
// exists, SSH/text sessions of other accounts must not keep their explicit file roots alive in
// the background. On a headless host with no graphical login, active text/SSH sessions remain
// valid so remote file browsing still works. SSH terminal and system scp/sftp do not use this.
func FileWorkerSessions(sessions []LoginSession) []LoginSession {
	usable := make([]LoginSession, 0, len(sessions))
	graphical := make([]LoginSession, 0, len(sessions))
	for _, s := range sessions {
		if !s.Usable() {
			continue
		}
		usable = append(usable, s)
		if IsGraphicalSession(s) {
			graphical = append(graphical, s)
		}
	}
	if len(graphical) > 0 {
		return graphical
	}
	return usable
}

// ActiveUIDs returns unique UIDs allowed for file-worker routing, sorted deterministically.
func ActiveUIDs(sessions []LoginSession) []int {
	seen := make(map[int]bool)
	var uids []int
	for _, s := range FileWorkerSessions(sessions) {
		if seen[s.UID] {
			continue
		}
		seen[s.UID] = true
		uids = append(uids, s.UID)
	}
	sort.Ints(uids)
	return uids
}

// PrimaryActiveUID chooses the deterministic foreground-most account: local graphical-capable
// sessions first, then other active text sessions. Callers that need actual display environment
// still perform the /proc check. Multiple active seats are handled by stable UID ordering; the
// remote protocol has no per-seat selection.
func PrimaryActiveUID(sessions []LoginSession) (int, bool) {
	var candidates []LoginSession
	for _, s := range FileWorkerSessions(sessions) {
		candidates = append(candidates, s)
	}
	if len(candidates) == 0 {
		return 0, false
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.Remote != b.Remote {
			return !a.Remote // local first
		}
		if (a.Seat != "") != (b.Seat != "") {
			return a.Seat != ""
		}
		if a.UID != b.UID {
			return a.UID < b.UID
		}
		return a.ID < b.ID
	})
	return candidates[0].UID, true
}

func sortLoginSessions(sessions []LoginSession) {
	sort.SliceStable(sessions, func(i, j int) bool {
		a, b := sessions[i], sessions[j]
		if a.UID != b.UID {
			return a.UID < b.UID
		}
		if a.Active != b.Active {
			return a.Active
		}
		return a.ID < b.ID
	})
}

func cloneLoginSessions(in []LoginSession) []LoginSession {
	return append([]LoginSession(nil), in...)
}

// queryLoginSessions tries the system bus first and then the loginctl compatibility path. The
// returned error mentions both failure classes but never includes session environment.
func queryLoginSessions(ctx context.Context) ([]LoginSession, error) {
	dbusCtx, cancel := context.WithTimeout(ctx, loginQueryTimeout)
	defer cancel()
	sessions, err := queryLoginSessionsDBus(dbusCtx)
	if err == nil {
		return sessions, nil
	}
	cliCtx, cliCancel := context.WithTimeout(ctx, loginQueryTimeout)
	defer cliCancel()
	cliSessions, cliErr := queryLoginSessionsCLI(cliCtx)
	if cliErr == nil {
		return cliSessions, nil
	}
	return nil, fmt.Errorf("logind session query unavailable (dbus: %v; loginctl: %v)", err, cliErr)
}

func queryLoginSessionsDBus(ctx context.Context) ([]LoginSession, error) {
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	obj := conn.Object("org.freedesktop.login1", "/org/freedesktop/login1")
	var entries []loginSessionEntry
	call := obj.CallWithContext(ctx, "org.freedesktop.login1.Manager.ListSessions", 0)
	if call.Err != nil {
		return nil, call.Err
	}
	if err := call.Store(&entries); err != nil {
		return nil, err
	}
	out := make([]LoginSession, 0, len(entries))
	for _, e := range entries {
		s := LoginSession{ID: e.ID, UID: int(e.UID), Name: e.Name, Seat: e.Seat, Path: e.Path}
		props := make(map[string]dbus.Variant)
		sessionObj := conn.Object("org.freedesktop.login1", e.Path)
		getAll := sessionObj.CallWithContext(ctx, "org.freedesktop.DBus.Properties.GetAll", 0, "org.freedesktop.login1.Session")
		if getAll.Err != nil {
			return nil, getAll.Err
		}
		if err := getAll.Store(&props); err != nil {
			return nil, err
		}
		applyLoginProperties(&s, props)
		out = append(out, s)
	}
	return out, nil
}

func applyLoginProperties(s *LoginSession, props map[string]dbus.Variant) {
	if s == nil {
		return
	}
	for key, target := range map[string]*string{
		"Name": &s.Name, "Class": &s.Class, "Type": &s.Type,
		"State": &s.State, "Seat": &s.Seat, "Display": &s.Display,
	} {
		if v, ok := props[key]; ok {
			if value, ok := v.Value().(string); ok {
				*target = value
			}
		}
	}
	if v, ok := props["Active"]; ok {
		switch value := v.Value().(type) {
		case bool:
			s.Active = value
		case string:
			s.Active = parseLogindBool(value)
		}
	}
	if v, ok := props["Remote"]; ok {
		if value, ok := v.Value().(bool); ok {
			s.Remote = value
		}
	}
	if v, ok := props["Leader"]; ok {
		switch value := v.Value().(type) {
		case uint32:
			s.Leader = value
		case uint64:
			s.Leader = uint32(value)
		}
	}
	if v, ok := props["VTNr"]; ok {
		if value, ok := v.Value().(uint32); ok {
			s.VTNr = value
		}
	}
}

func queryLoginSessionsCLI(ctx context.Context) ([]LoginSession, error) {
	out, err := exec.CommandContext(ctx, "loginctl", "list-sessions", "--all", "--no-legend", "--no-pager").Output()
	if err != nil {
		return nil, err
	}
	var sessions []LoginSession
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		uid, err := strconv.Atoi(fields[1])
		if err != nil || fields[0] == "" {
			continue
		}
		s := LoginSession{ID: fields[0], UID: uid, Name: fields[2]}
		if len(fields) >= 4 && fields[3] != "-" {
			s.Seat = fields[3]
		}
		show, err := exec.CommandContext(ctx, "loginctl", "show-session", s.ID,
			"-p", "Active", "-p", "Class", "-p", "Name", "-p", "Type", "-p", "State",
			"-p", "Remote", "-p", "Seat", "-p", "Display", "-p", "Leader", "-p", "VTNr").Output()
		if err != nil {
			if sessionGoneErr(err) {
				continue
			}
			// list-sessions is only a snapshot. A timeout/D-Bus failure while reading one
			// entry must not become a successful truncated list: callers could mistake it
			// for logout and permanently close file handles or stop healthy trays.
			return nil, fmt.Errorf("loginctl show-session %s: %w", s.ID, err)
		}
		info := parseLoginctlKV(string(show))
		s.Active = parseLogindBool(info["Active"])
		s.Class, s.Type, s.State = info["Class"], info["Type"], info["State"]
		s.Display = info["Display"]
		if info["Name"] != "" {
			s.Name = info["Name"]
		}
		if info["Seat"] != "" {
			s.Seat = info["Seat"]
		}
		s.Remote = parseLogindBool(info["Remote"])
		s.Leader = parseLogindUint32(info["Leader"])
		s.VTNr = parseLogindUint32(info["VTNr"])
		sessions = append(sessions, s)
	}
	return sessions, nil
}

// sessionGoneErr recognizes loginctl's deterministic "no such session" races between
// list-sessions and show-session. Other exits, including timeouts and D-Bus failures,
// must invalidate the whole snapshot instead of silently dropping a live UID.
func sessionGoneErr(err error) bool {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return false
	}
	stderr := strings.ToLower(string(exitErr.Stderr))
	for _, marker := range []string{"no such session", "unknown session", "session not found"} {
		if strings.Contains(stderr, marker) {
			return true
		}
	}
	return false
}

func parseLogindBool(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	return v == "yes" || v == "true" || v == "1"
}

func parseLogindUint32(v string) uint32 {
	n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
	if err != nil {
		return 0
	}
	return uint32(n)
}

// parseLoginctlKV parses `loginctl show-session -p Key=Value` output. It lives next to the CLI
// adapter so both former callers can share identical semantics.
func parseLoginctlKV(out string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.IndexByte(line, '='); i >= 0 {
			m[line[:i]] = line[i+1:]
		}
	}
	return m
}
