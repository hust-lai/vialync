package transport

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hust-lai/vialync/core/cpcert"
)

// PRIVATE-P1-01: signed Control Plane revocation list.
//
// The list is an operator-provided file (VIALYNC_CP_REVOCATIONS) signed by a trusted root. When the
// variable is empty the feature is off and behaviour is unchanged. Any read/parse/verify failure, an
// expired list, or a serial that went backwards is fail-closed: a damaged revocation document must never
// be treated as "nothing is revoked".
var revMu sync.Mutex

// cpRevocationsPath returns the configured revocation list path (empty = feature disabled).
func cpRevocationsPath() string { return strings.TrimSpace(os.Getenv("VIALYNC_CP_REVOCATIONS")) }

// cpRevocationSerialPath returns where the highest accepted serial is persisted. It sits next to the
// Control Plane pin store so a rolled-back list cannot reuse an older serial after a restart.
func cpRevocationSerialPath() string {
	if p := strings.TrimSpace(os.Getenv("VIALYNC_CP_REVOCATIONS_SERIAL")); p != "" {
		return p
	}
	dir, err := MachineConfigDir()
	if err != nil || dir == "" {
		return ""
	}
	return filepath.Join(dir, "cp-revocations.serial")
}

// checkCPRevoked rejects a peer whose static key appears in a valid revocation list.
func checkCPRevoked(host string, peerStatic []byte) error {
	if cpRevocationsPath() == "" {
		return nil
	}
	list, err := loadCPRevocations()
	if err != nil {
		return fmt.Errorf("control plane %s: %w", host, err)
	}
	if list.Revoked(peerStatic) {
		return fmt.Errorf("control plane %s: %w (sha256 %s)", host, cpcert.ErrRevoked,
			cpcert.StaticKeySHA256(peerStatic))
	}
	return nil
}

// loadCPRevocations reads, authenticates and anti-rollback-checks the configured list.
func loadCPRevocations() (*cpcert.RevocationList, error) {
	path := cpRevocationsPath()
	list, err := cpcert.LoadRevocationsFile(path)
	if err != nil {
		return nil, err
	}
	if err := list.Verify(cpcert.Roots(), time.Now()); err != nil {
		return nil, err
	}

	revMu.Lock()
	defer revMu.Unlock()
	serialPath := cpRevocationSerialPath()
	if serialPath == "" {
		return nil, fmt.Errorf("no machine config dir to persist the revocation serial")
	}
	accepted, err := readRevocationSerial(serialPath)
	if err != nil {
		return nil, err
	}
	if list.Serial < accepted {
		return nil, fmt.Errorf("%w: list serial %d is older than accepted %d",
			cpcert.ErrRevocationRollback, list.Serial, accepted)
	}
	if list.Serial > accepted {
		if err := writeRevocationSerial(serialPath, list.Serial); err != nil {
			return nil, err
		}
	}
	return list, nil
}

// readRevocationSerial returns the highest accepted serial (0 when the file does not exist yet).
func readRevocationSerial(path string) (uint64, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("read revocation serial: %w", err)
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("revocation serial file is corrupt: %w", err)
	}
	return n, nil
}

// writeRevocationSerial persists the highest accepted serial atomically (0600).
func writeRevocationSerial(path string, serial uint64) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".cprevoke-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(strconv.FormatUint(serial, 10) + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
