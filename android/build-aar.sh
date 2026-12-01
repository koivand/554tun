#!/usr/bin/env bash
# Builds the Go library cloaktun into an AAR and places it in app/libs/.
# Requirements: Go 1.21+, Android NDK, ANDROID_NDK_HOME set, internet access.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

echo "[1/3] install gomobile (once)"
go install golang.org/x/mobile/cmd/gomobile@latest
go install golang.org/x/mobile/cmd/gobind@latest
export PATH="$PATH:$(go env GOPATH)/bin"

echo "[2/3] gomobile init"
gomobile init

echo "[3/3] build AAR"
cd "$HERE/../androidlib"
go mod tidy
gomobile bind -target=android -androidapi 21 \
    -o "$HERE/app/libs/cloaktun.aar" \
    github.com/rtspcloak/cloaktun

echo "Done: app/libs/cloaktun.aar"
