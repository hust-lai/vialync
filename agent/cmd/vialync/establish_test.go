package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hust-lai/vialync/core/config"
	"github.com/hust-lai/vialync/core/cperr"
	pb "github.com/hust-lai/vialync/core/proto"
)

// TestCpRejectEnum verifies the P3-61 structured-error-code path: a Control-Plane rejection tagged with an
// ErrorCode branches via isAccessDenied/isConcurrentRelayLimit by that code (not by message wording).
func TestCpRejectEnum(t *testing.T) {
	if rejectCode(errors.New("plain failure")) != pb.ErrorCode_ERR_NONE {
		t.Fatal("an untagged error must report ERR_NONE")
	}
	ad := cpReject("session failed: wrong key", pb.ErrorCode_ERR_ACCESS_DENIED)
	if rejectCode(ad) != pb.ErrorCode_ERR_ACCESS_DENIED {
		t.Fatal("rejectCode should surface the access-denied code")
	}
	if !isAccessDenied(ad) {
		t.Fatal("isAccessDenied must honor the ERR_ACCESS_DENIED enum regardless of wording")
	}
	rl := cpReject("relay denied: concurrent cap", pb.ErrorCode_ERR_CONCURRENT_RELAY_LIMIT)
	if !isConcurrentRelayLimit(rl) {
		t.Fatal("isConcurrentRelayLimit must honor the ERR_CONCURRENT_RELAY_LIMIT enum")
	}
	if isAccessDenied(rl) {
		t.Fatal("a relay-limit rejection must not be classified as access-denied")
	}
}

// TestCredTempDisabled verifies the credential-mode branch: only an error carrying the structured
// cred_temp_disabled token makes the CLI switch to the fixed password. A generic "access denied" must NOT,
// so a wrong/expired temporary password still takes the refresh/re-enter path.
func TestCredTempDisabled(t *testing.T) {
	if credTempDisabled(nil) {
		t.Fatal("nil must not be classified as a disabled temporary password")
	}
	if credTempDisabled(errors.New("access denied: wrong")) {
		t.Fatal("a plain access-denied error must not be classified as cred_temp_disabled")
	}
	disabled := errors.New(cperr.WithCode(cperr.CredTempDisabled,
		"access denied: the temporary password is disabled on this device; use the fixed password"))
	if !credTempDisabled(disabled) {
		t.Fatal("cred_temp_disabled must be honored")
	}
}

// TestIPCSecPWFieldsRoundTrip guards the CLI↔daemon contract for delegated fixed-password sessions (the whole
// handshake runs on one IPC connection and one CP connection): the nonce, the proof and the forward session
// handle must all survive the JSON hop, and a normal Access-Key request must stay byte-compatible.
func TestIPCSecPWFieldsRoundTrip(t *testing.T) {
	nonce := base64.StdEncoding.EncodeToString([]byte("nonce-bytes"))
	proof := base64.StdEncoding.EncodeToString([]byte("proof-bytes"))

	// 1) The daemon hands the nonce out as its own reply type on the same connection.
	nonceRep, err := json.Marshal(ipcReply{T: "nonce", Nonce: nonce})
	if err != nil {
		t.Fatalf("marshal nonce reply: %v", err)
	}
	var gotNonce ipcReply
	if err := json.Unmarshal(nonceRep, &gotNonce); err != nil || gotNonce.T != "nonce" || gotNonce.Nonce != nonce {
		t.Fatalf("nonce reply round trip failed: %+v err=%v", gotNonce, err)
	}

	// 2) The follow-up message carries only the proof — the daemon already holds the nonce.
	proofReq, err := json.Marshal(ipcRequest{T: "secpwproof", SecPWProof: proof})
	if err != nil {
		t.Fatalf("marshal proof: %v", err)
	}
	var gotProof ipcRequest
	if err := json.Unmarshal(proofReq, &gotProof); err != nil || gotProof.SecPWProof != proof {
		t.Fatalf("proof round trip failed: %+v err=%v", gotProof, err)
	}
	if strings.Contains(string(proofReq), "nonce") {
		t.Fatalf("proof message must not repeat the nonce: %s", proofReq)
	}

	// 3) Port-forward sessions: the handle must survive both directions of the JSON hop.
	sess, err := json.Marshal(ipcRequest{T: "secpwstream", SecPWSession: "h-1", Kind: "forward", Fwd: "127.0.0.1:80"})
	if err != nil {
		t.Fatalf("marshal session request: %v", err)
	}
	var gotSess ipcRequest
	if err := json.Unmarshal(sess, &gotSess); err != nil || gotSess.SecPWSession != "h-1" || !strings.Contains(string(sess), "sec_pw_session") {
		t.Fatalf("session handle round trip failed: %+v err=%v", gotSess, err)
	}
	openRep, _ := json.Marshal(ipcReply{T: "ok", Handle: "h-1"})
	var gotOpenRep ipcReply
	if err := json.Unmarshal(openRep, &gotOpenRep); err != nil || gotOpenRep.Handle != "h-1" {
		t.Fatalf("session open reply round trip failed: %+v err=%v", gotOpenRep, err)
	}

	// 4) A plain Access-Key open must stay byte-compatible with older daemons (no fixed-password fields).
	plain, err := json.Marshal(ipcRequest{T: "open", Device: "123456789", AccessKey: "k"})
	if err != nil {
		t.Fatalf("marshal plain: %v", err)
	}
	if strings.Contains(string(plain), "sec_pw") {
		t.Fatalf("plain open request must not carry fixed-password fields: %s", plain)
	}
}

// TestSecPWModeCachePromptOnce guards the long-lived-forward fix: the fixed password is asked at most once per
// process, even when many forwarded connections race to build tunnels.
func TestSecPWModeCachePromptOnce(t *testing.T) {
	var calls atomic.Int32
	m := &secPWMode{}
	m.cachePromptWith(func() string {
		calls.Add(1)
		return "pw"
	})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := m.prompt(); got != "pw" {
				t.Errorf("prompt = %q, want pw", got)
			}
		}()
	}
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Fatalf("prompt ran %d times, want exactly 1", n)
	}
}

// TestPruneStaleForwardRules: a forward rule whose device is no longer on the account must be dropped (so its
// managed listener and `vialync forward list` entry disappear), while rules for devices still on the account stay.
func TestPruneStaleForwardRules(t *testing.T) {
	const liveID, deadID = "11112222", "33334444"
	rules := []config.ForwardRule{
		{Device: liveID, Alias: "live", LocalPort: 11080, Enabled: true},
		{Device: deadID, Alias: "stale", LocalPort: 12250, Enabled: true},
		{Device: liveID, Alias: "live-2", LocalPort: 11081, Enabled: true},
	}
	kept, dropped := pruneStaleForwardRules(rules, map[string]bool{liveID: true})
	if !dropped {
		t.Fatal("a rule for a device off the account must be reported as dropped")
	}
	if len(kept) != 2 {
		t.Fatalf("kept %d rules, want 2", len(kept))
	}
	for _, r := range kept {
		if r.Device != liveID {
			t.Fatalf("kept rule for %q, want only %q", r.Device, liveID)
		}
	}
	// Every device still on the account: nothing to drop.
	if _, d := pruneStaleForwardRules(kept, map[string]bool{liveID: true}); d {
		t.Fatal("no rule should be dropped when every device is still on the account")
	}
}

// TestReconcileDropsSupersededDeviceName: renaming a device on the account must remove its PREVIOUS name from the
// local alias map, so one device never resolves under two names at once. Before the fix, the old and new names both
// mapped to the same id and `forward list` picked one at random per run — the reported "an unrelated `forward rm`
// changed another device's name" symptom (its name flipped between the stale and current one).
func TestReconcileDropsSupersededDeviceName(t *testing.T) {
	t.Setenv("VIALYNC_DATA_DIR", t.TempDir()) // keep cfg.Save() off the real ~/.vialync/config.yaml
	const renamedID, keptID, deadID = "333333333", "11112222", "99998888"
	cfg := &config.Config{Devices: map[string]string{
		"old-name": renamedID, // superseded name of the device that was renamed to "hello"
		"hello":    renamedID, // current canonical name of that device
		"stable":   keptID,
		"gone":     deadID, // device no longer on the account
	}}
	list := &pb.DeviceList{Devices: []*pb.DeviceInfo{
		{DeviceId: renamedID, Alias: "hello", DeviceName: "test-device"},
		{DeviceId: keptID, DeviceName: "stable"},
	}}
	reconcileDeviceList(list, cfg, false)

	if got := cfg.Devices["old-name"]; got != "" {
		t.Fatalf("superseded name still resolves to %q; want it removed", got)
	}
	if got := cfg.Devices["hello"]; got != renamedID {
		t.Fatalf("canonical name maps to %q, want %q", got, renamedID)
	}
	if got := cfg.Devices["stable"]; got != keptID {
		t.Fatalf("stable device name maps to %q, want %q", got, keptID)
	}
	if _, ok := cfg.Devices["gone"]; ok {
		t.Fatal("a name for a device off the account must be dropped")
	}
	// Exactly the canonical names remain — one per device, so the map is unambiguous for forward-list name lookup.
	if len(cfg.Devices) != 2 {
		t.Fatalf("cfg.Devices has %d entries, want 2: %v", len(cfg.Devices), cfg.Devices)
	}
}
