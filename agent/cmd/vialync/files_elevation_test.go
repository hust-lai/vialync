//go:build !windows

package main

import (
	"testing"

	"github.com/spf13/cobra"
)

func TestFilesCommandNeedsNoElevationForEveryLeaf(t *testing.T) {
	files := &cobra.Command{Use: "files"}
	list := &cobra.Command{Use: "list"}
	read := &cobra.Command{Use: "read"}
	trash := &cobra.Command{Use: "trash"}
	trashList := &cobra.Command{Use: "list"}
	files.AddCommand(list, read, trash)
	trash.AddCommand(trashList)

	for name, cmd := range map[string]*cobra.Command{
		"files":      files,
		"list":       list,
		"read":       read,
		"trash list": trashList,
	} {
		if !filesCommandNeedsNoElevation(cmd, true) {
			t.Errorf("%s should not elevate in daemon delegate mode", name)
		}
		if filesCommandNeedsNoElevation(cmd, false) {
			t.Errorf("%s may elevate when no root daemon delegation exists", name)
		}
	}

	other := &cobra.Command{Use: "devices"}
	if filesCommandNeedsNoElevation(other, true) {
		t.Fatal("non-files command must not be covered by the files exemption")
	}
}
