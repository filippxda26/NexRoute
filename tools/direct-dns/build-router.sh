#!/bin/sh
set -eu
cd "$(dirname "$0")"
: "${GOARCH:?set GOARCH to the router CPU architecture (e.g. arm64, amd64, mipsle)}"
CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags '-s -w' -o "${1:-nexroute-direct-dns}" .
