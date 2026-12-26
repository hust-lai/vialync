//go:build !windows

package main

// enableUTF8Console is a no-op off Windows: Linux and macOS terminals are UTF-8 by default, and Go's raw
// UTF-8 string output needs no code-page switching there.
func enableUTF8Console() {}
