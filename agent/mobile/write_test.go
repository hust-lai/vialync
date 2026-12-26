package mobile

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNewPathUploaderValidation(t *testing.T) {
	if _, err := NewPathUploader(nil); err == nil {
		t.Error("nil options must fail")
	}
	if _, err := NewPathUploader(&PathUploadOptions{RootID: "home", Path: "a", Size: 1, Fd: 0}); err == nil {
		t.Error("fd 0 must fail")
	}
	if _, err := NewPathUploader(&PathUploadOptions{Path: "a", Size: 1, Fd: 1}); err == nil {
		t.Error("missing root id must fail")
	}
	if _, err := NewPathUploader(&PathUploadOptions{RootID: "home", Size: 1, Fd: 1}); err == nil {
		t.Error("missing path must fail")
	}
	if _, err := NewPathUploader(&PathUploadOptions{RootID: "home", Path: "a", Size: -1, Fd: 1}); err == nil {
		t.Error("negative size must fail")
	}

	_, fd := tempFD(t)
	u, err := NewPathUploader(&PathUploadOptions{RootID: "home", Path: "docs/2026/a.pdf", Size: 5, Fd: fd})
	if err != nil {
		t.Fatalf("NewPathUploader: %v", err)
	}
	res := u.Result()
	if res.Name != "a.pdf" || res.StoredName != "docs/2026/a.pdf" || res.Size != 5 || res.State != StateRunning {
		t.Errorf("initial result = %+v", res)
	}
	if u.Route() != "" {
		t.Errorf("route before Start = %q", u.Route())
	}
	u.Close() // not started → closes the fd and returns immediately
}

// TestWriteJSONShape locks the M3 control-operation JSON: stable keys, application refusals carry the agent's
// error code and are not Go errors.
func TestWriteJSONShape(t *testing.T) {
	success := mustMarshal(opView{Version: browseJSONVersion, OK: true, Path: "docs/new"})
	wantSuccess := `{"version":1,"ok":true,"errorCode":0,"error":"","path":"docs/new","trashed":false,"bytes":0,"trashPath":""}`
	if success != wantSuccess {
		t.Errorf("mkdir view = %s, want %s", success, wantSuccess)
	}

	refused := mustMarshal(opView{Version: browseJSONVersion, ErrorCode: 22, Error: "根目录只读"})
	var back opView
	if err := json.Unmarshal([]byte(refused), &back); err != nil {
		t.Fatalf("refusal view is not valid JSON: %v", err)
	}
	if back.OK || back.ErrorCode != 22 || back.Error == "" {
		t.Errorf("refusal view round trip = %+v", back)
	}

	del := mustMarshal(opView{Version: browseJSONVersion, OK: true, Path: "docs/a.pdf", Trashed: true, Bytes: 12, TrashPath: ".trash/a.pdf"})
	for _, key := range []string{`"trashed":true`, `"bytes":12`, `"trashPath":".trash/a.pdf"`} {
		if !strings.Contains(del, key) {
			t.Errorf("delete view %s misses %s", del, key)
		}
	}

	trash := mustMarshal(trashView{Version: browseJSONVersion, RootID: "home", Entries: []trashEntryView{}})
	wantTrash := `{"version":1,"rootId":"home","entries":[]}`
	if trash != wantTrash {
		t.Errorf("trash view = %s, want %s", trash, wantTrash)
	}
}

// TestPathUploadPersistSendRecord: writing into a root lands in the same history as the inbox uploads, marked
// "send" and scoped to the destination root/path so Android can show it under the right device/root.
func TestPathUploadPersistSendRecord(t *testing.T) {
	if err := Init(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	u := &PathUploader{
		opts: PathUploadOptions{
			DeviceID: "123456789", TransferID: "tid-w1", RootID: "home", Path: "docs/a.pdf", Name: "a.pdf", Size: 10,
		},
		transferID: "tid-w1",
		createdAt:  2000,
		result: FileResult{
			Name: "a.pdf", StoredName: "docs/a.pdf", Size: 10, ResumeOffset: 10,
			TransferredBytes: 10, Route: RouteDirect, State: StateRunning,
		},
	}
	u.persist(StateDone, 0, "")

	var store transferStore
	if err := json.Unmarshal([]byte(ListTransfersJSON()), &store); err != nil {
		t.Fatal(err)
	}
	if len(store.Transfers) != 1 {
		t.Fatalf("records = %d, want 1", len(store.Transfers))
	}
	rec := store.Transfers[0]
	if rec.Direction != DirectionSend || rec.RootID != "home" || rec.TargetPath != "docs/a.pdf" {
		t.Fatalf("send record = %+v", rec)
	}
	if rec.SourcePath != "" || rec.TargetURI != "" {
		t.Errorf("send record leaked receive fields: %+v", rec)
	}
	if rec.State != StateDone || rec.TotalBytes != 10 {
		t.Fatalf("record totals = %+v", rec)
	}
	f := rec.Files[0]
	if f.Name != "a.pdf" || f.StoredName != "docs/a.pdf" || f.TransferredBytes != 10 {
		t.Fatalf("file row = %+v", f)
	}
}
