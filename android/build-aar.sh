#!/usr/bin/env bash
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

echo "[1/4] install gomobile + gobind"
go install golang.org/x/mobile/cmd/gomobile@latest
go install golang.org/x/mobile/cmd/gobind@latest
export PATH="$PATH:$(go env GOPATH)/bin"

echo "[2/4] resolve module deps (tools.go keeps golang.org/x/mobile in the graph)"
cd "$HERE/../androidlib"
go mod tidy

echo "[3/4] gomobile init"
gomobile init

echo "[4/4] build AAR"
mkdir -p "$HERE/app/libs"
gomobile bind -target=android -androidapi 21 \
    -ldflags="-checklinkname=0" \
    -o "$HERE/app/libs/cloaktun.aar" \
    github.com/rtspcloak/cloaktun

echo "Done: app/libs/cloaktun.aar"
