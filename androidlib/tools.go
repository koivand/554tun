//go:build tools
// +build tools

// This file is never compiled into the library. Its only purpose is to keep
// golang.org/x/mobile in the module dependency graph, which `gomobile bind`
// requires. `go mod tidy` preserves the dependency because of this import.
package cloaktun

import _ "golang.org/x/mobile/bind"
