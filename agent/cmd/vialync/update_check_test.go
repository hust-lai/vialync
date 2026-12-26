package main

import (
	"testing"

	"github.com/spf13/cobra"
)

func newUpdateCheckTestCommand(t *testing.T, name string, args ...string) *cobra.Command {
	t.Helper()
	root := &cobra.Command{Use: "vialync"}
	cmd := &cobra.Command{Use: name, Run: func(*cobra.Command, []string) {}}
	cmd.Flags().Bool("check", false, "check only")
	root.AddCommand(cmd)
	if err := cmd.ParseFlags(args); err != nil {
		t.Fatalf("ParseFlags(%v): %v", args, err)
	}
	return cmd
}

func TestUpdateCheckVersionDecisionDoesNotRequireInstallGuard(t *testing.T) {
	// A development build is still "updatable" by the ordering function; runUpdate's check-only branch
	// returns before isDevelopmentVersion, while an actual update keeps that guard.
	if !isDevelopmentVersion("0.0.1-dev") {
		t.Fatal("test fixture must be a development build")
	}
	if !updateAvailable("0.0.1-dev", "v0.0.70") {
		t.Fatal("existing version ordering should report a release as newer than the dev fixture")
	}
	if isDevelopmentVersion("v0.0.70") {
		t.Fatal("release version must not be classified as a development build")
	}
	if updateAvailable("v0.0.70", "v0.0.70") {
		t.Fatal("same version must be reported as up to date")
	}
}

func TestUpdateCheckOnly(t *testing.T) {
	tests := []struct {
		name    string
		command string
		args    []string
		want    bool
	}{
		{name: "check", command: "update", args: []string{"--check"}, want: true},
		{name: "check explicit true", command: "update", args: []string{"--check=true"}, want: true},
		{name: "check false", command: "update", args: []string{"--check=false"}, want: false},
		{name: "actual update", command: "update", want: false},
		{name: "unrelated command", command: "devices", args: []string{"--check"}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := newUpdateCheckTestCommand(t, tt.command, tt.args...)
			if got := updateCheckOnly(cmd); got != tt.want {
				t.Fatalf("updateCheckOnly() = %v, want %v", got, tt.want)
			}
		})
	}
	if updateCheckOnly(nil) {
		t.Fatal("nil command must not be classified as check-only")
	}
}
