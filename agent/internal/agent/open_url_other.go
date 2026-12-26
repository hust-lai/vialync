//go:build !linux && !darwin && !windows

// open_url_other.go No-op URL opener on uncommon platforms without a desktop
// environment.
package agent

// openURL is a no-op on other uncommon platforms, where there is no standard
// way to launch a desktop browser.
func openURL(url string) {}
