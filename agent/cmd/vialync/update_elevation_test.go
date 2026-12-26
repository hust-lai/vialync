//go:build !windows

package main

import "testing"

func TestRootManagedUpdateCheckNeverElevates(t *testing.T) {
	check := newUpdateCheckTestCommand(t, "update", "--check")
	if shouldElevateRootManagedCommand(check, true) {
		t.Fatal("update --check must not elevate on a root-managed host")
	}
	if shouldElevateRootManagedCommand(check, false) {
		t.Fatal("update --check must not elevate on a user-managed host")
	}

	actual := newUpdateCheckTestCommand(t, "update")
	if !shouldElevateRootManagedCommand(actual, true) {
		t.Fatal("an actual update must retain the existing root-managed elevation policy")
	}
	if shouldElevateRootManagedCommand(actual, false) {
		t.Fatal("an actual update on a user-managed host must not gain elevation")
	}
}
