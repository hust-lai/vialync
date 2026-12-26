// persist.go: the forward store — stable per-device port assignments plus the persistent ("keep
// alive") set, persisted as JSON in the app-private config dir (atomic temp+rename writes).
package goclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
)

// fwdEntry is one device's persisted forward state.
type fwdEntry struct {
	Device     string `json:"device"`
	LocalPort  int    `json:"local_port"`
	Persistent bool   `json:"persistent"`
}

// Typed forward-store failures (ANDROID-P1-12): a corrupt store is quarantined and rebuilt empty; an
// unreadable one forces read-only mode so the app never overwrites state it could not read.
var (
	errForwardsCorrupt    = errors.New("forwards corrupt")
	errForwardsUnreadable = errors.New("forwards unreadable")
)

// fwdStore is the in-memory mirror of forwards.json.
type fwdStore struct {
	mu       sync.Mutex
	path     string
	entries  map[string]*fwdEntry // device ID → entry
	readOnly bool                 // set by the client in safe mode: refuse to overwrite unreadable state
}

// newFwdStore builds an empty store rooted at dir.
func newFwdStore(dir string) *fwdStore {
	return &fwdStore{
		path:    filepath.Join(dir, "forwards.json"),
		entries: make(map[string]*fwdEntry),
	}
}

// Path returns the on-disk path of forwards.json.
func (s *fwdStore) Path() string { return s.path }

// loadFwdStore reads forwards.json (missing file = empty store).
func loadFwdStore(dir string) (*fwdStore, error) {
	s := newFwdStore(dir)
	data, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("%w: %v", errForwardsUnreadable, err)
	}
	if err := json.Unmarshal(data, &s.entries); err != nil {
		return nil, fmt.Errorf("%w: %v", errForwardsCorrupt, err)
	}
	return s, nil
}

// save persists the store atomically (temp file + rename, 0600).
func (s *fwdStore) save() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readOnly {
		return errReadOnly
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	data, err := json.MarshalIndent(s.entries, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal forwards.json: %w", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return fmt.Errorf("write forwards.json.tmp: %w", err)
	}
	if err := os.Rename(tmp, s.path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("rename forwards.json: %w", err)
	}
	return nil
}

// setPort records the stable port assignment for a device.
func (s *fwdStore) setPort(deviceID string, port int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[deviceID]
	if !ok {
		e = &fwdEntry{Device: deviceID}
		s.entries[deviceID] = e
	}
	e.LocalPort = port
	return nil
}

// setPersistent toggles the persistent flag (creating the entry if needed).
func (s *fwdStore) setPersistent(deviceID string, persist bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[deviceID]
	if !ok {
		e = &fwdEntry{Device: deviceID}
		s.entries[deviceID] = e
	}
	e.Persistent = persist
	return nil
}

// remove drops a device's entry entirely.
func (s *fwdStore) remove(deviceID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.entries, deviceID)
	return nil
}

// resetAndSave clears every account-scoped entry (logout) and persists the empty store. The stored
// ports are account-scoped too: leaving them would let the next account inherit a port assignment
// and persistent flag it never asked for.
func (s *fwdStore) resetAndSave() error {
	s.mu.Lock()
	s.entries = make(map[string]*fwdEntry)
	s.mu.Unlock()
	return s.save()
}

// portOf returns the persisted port for a device (if any).
func (s *fwdStore) portOf(deviceID string) (int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.entries[deviceID]; ok && e.LocalPort > 0 {
		return e.LocalPort, true
	}
	return 0, false
}

// persistentIDs returns the sorted persistent-set device IDs.
func (s *fwdStore) persistentIDs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ids []string
	for id, e := range s.entries {
		if e.Persistent {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// usedPorts returns the set of ports already assigned to any device.
func (s *fwdStore) usedPorts() map[int]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[int]bool, len(s.entries))
	for _, e := range s.entries {
		if e.LocalPort > 0 {
			out[e.LocalPort] = true
		}
	}
	return out
}
