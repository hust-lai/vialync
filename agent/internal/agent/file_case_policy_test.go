// file_case_policy_test.go covers AGENT-P2-03: case-insensitive path policy on Windows/macOS (APFS), the
// per-user data directory on the deny list, and the OS-resolved path re-check before open/write/delete/rename.

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	pb "github.com/hust-lai/vialync/core/proto"
)

func TestPolicyCaseFoldFor(t *testing.T) {
	cases := map[string]bool{
		"windows": true,
		"darwin":  true,
		"linux":   false,
		"freebsd": false,
	}
	for goos, want := range cases {
		if got := policyCaseFoldFor(goos); got != want {
			t.Errorf("policyCaseFoldFor(%q) = %v, want %v", goos, got, want)
		}
	}
}

func TestPathWithinFold(t *testing.T) {
	sep := string(filepath.Separator)
	outer := "/Users/Me/Secret"
	if !pathWithinFold(outer, "/users/me/secret/file.txt", true) {
		t.Fatal("folded comparison must treat a case variant as inside")
	}
	if pathWithinFold(outer, "/users/me/secret/file.txt", false) {
		t.Fatal("exact comparison must not treat a case variant as inside")
	}
	if !pathWithinFold(outer, outer+sep+"x", false) {
		t.Fatal("an exact descendant must be inside")
	}
	if pathWithinFold(outer, outer+"x", false) {
		t.Fatal("a sibling with the same prefix must not be inside")
	}
}

func TestDenySetCaseFoldingPolicy(t *testing.T) {
	// Store entries the way newDenySet does (platform-cleaned, folded) so the test is host-independent.
	denied := strings.ToLower(pathMatchKey("/users/me/.vialync"))
	folded := &denySet{paths: []string{denied}, caseFold: true}
	if !folded.match("/Users/Me/.VIALYNC/config.yaml") {
		t.Fatal("a case-variant path must match the denied directory when folding")
	}
	exact := &denySet{paths: []string{denied}, caseFold: false}
	if exact.match("/Users/Me/.VIALYNC/config.yaml") {
		t.Fatal("exact comparison must not match a case variant")
	}
	if !exact.match("/users/me/.vialync/config.yaml") {
		t.Fatal("the exact path must match")
	}
}

// TestCaseVariantCannotReachDeniedPath exercises the real handlers with a differently-cased spelling. It only
// runs where the host filesystem folds case (Windows, macOS); on a case-sensitive host the variant would be a
// distinct path and must not be treated as the denied one.
func TestCaseVariantCannotReachDeniedPath(t *testing.T) {
	if !policyCaseFold {
		t.Skip("host filesystem is case-sensitive; case-variant bypass does not apply")
	}
	base := t.TempDir()
	secretDir := filepath.Join(base, ".vialync")
	if err := os.Mkdir(secretDir, 0700); err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(secretDir, "config.yaml"), "secret")
	mustWriteFile(t, filepath.Join(base, "ok.txt"), "public")

	roots := resolveFileRoots([]FileRootConfig{{RootID: "home", Path: base, Writable: true}})
	svc := &fileService{roots: roots, rootByID: rootMap(roots), deny: newDenySet([]string{secretDir})}
	ops := newLocalFileOps(svc)
	t.Cleanup(ops.Close)

	const variant = ".VIALYNC/config.yaml"
	if ack := ops.Open(&pb.FileOpen{RootId: "home", Path: variant}); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Errorf("open of a case variant = %+v, want ERR_FILE_PATH_FORBIDDEN", ack)
	}
	if ack := ops.OpenWrite(&pb.FileOpenWrite{RootId: "home", Path: variant, Truncate: true}); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Errorf("open_write of a case variant = %+v, want ERR_FILE_PATH_FORBIDDEN", ack)
	}
	if ack := ops.Delete(&pb.FileDelete{RootId: "home", Path: variant, Permanent: true}); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Errorf("delete of a case variant = %+v, want ERR_FILE_PATH_FORBIDDEN", ack)
	}
	if ack := ops.Rename(&pb.FileRename{RootId: "home", From: "ok.txt", To: variant, Overwrite: true}); ack.Success || ack.ErrorCode != pb.ErrorCode_ERR_FILE_PATH_FORBIDDEN {
		t.Errorf("rename onto a case variant = %+v, want ERR_FILE_PATH_FORBIDDEN", ack)
	}
	// The denied file must still exist with its content intact (no truncate/delete happened).
	if data, err := os.ReadFile(filepath.Join(secretDir, "config.yaml")); err != nil || string(data) != "secret" {
		t.Fatalf("denied file was modified: data=%q err=%v", data, err)
	}
	// A legitimate file keeps working.
	if ack := ops.Open(&pb.FileOpen{RootId: "home", Path: "ok.txt"}); !ack.Success {
		t.Errorf("open of a normal file = %+v, want success", ack)
	}
}

// TestBuiltinDenyIncludesPerUserDataDir pins that the per-user data directory is excluded from the read-all
// root (the Access Key and identity live there).
func TestBuiltinDenyIncludesPerUserDataDir(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Skip("no home directory")
	}
	want := canonicalPolicyPath(filepath.Join(home, ".vialync"))
	if want == "" {
		t.Skip("cannot canonicalize the home directory")
	}
	found := false
	for _, p := range newDenySet(nil).entries() {
		if p == want {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("per-user data dir %q is not on the built-in deny list", want)
	}
}
