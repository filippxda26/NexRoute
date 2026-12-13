#!/bin/bash
set -euo pipefail
[ "$#" = 2 ] || { echo "Usage: $0 <OpenWrt package arch> <output binary>" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
target="$("$here/select-helper.sh" --target "$1")"
output="$(realpath -m "$2")"
case "$target" in
  amd64) arch=amd64; tune=GOAMD64=v1 ;;
  386) arch=386; tune=GO386=sse2 ;;
  arm64) arch=arm64; tune= ;;
  armv5|armv6|armv7) arch=arm; tune="GOARM=${target#armv}" ;;
  mips-softfloat|mipsle-softfloat) arch="${target%-softfloat}"; tune=GOMIPS=softfloat ;;
  mips64-softfloat|mips64le-softfloat) arch="${target%-softfloat}"; tune=GOMIPS64=softfloat ;;
  riscv64|loong64) arch="$target"; tune= ;;
  *) exit 2 ;;
esac
mkdir -p "$(dirname "$output")"
cd "$here"
opts=(GOOS=linux "GOARCH=$arch" CGO_ENABLED=0)
[ -z "$tune" ] || opts+=("$tune")
env -u GOARM -u GO386 -u GOAMD64 -u GOMIPS -u GOMIPS64 -u GOEXPERIMENT \
  "${opts[@]}" "${GO_BIN:-go}" build -tags ipmatch -trimpath -ldflags '-s -w' -o "$output" .
chmod 0755 "$output"
