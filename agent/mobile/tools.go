//go:build tools

// Package mobile pins the binding runtime used by `gomobile bind`. It is never compiled into the app: the
// tools build tag keeps golang.org/x/mobile in go.mod/go.sum for the AAR build (see scripts/build-aar.ps1).
package mobile

import _ "golang.org/x/mobile/bind"
