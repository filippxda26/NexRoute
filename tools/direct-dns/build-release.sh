#!/bin/bash
# Keep the architecture-independent APKs separate from optional native helpers.
set -euo pipefail

if [[ $# != 2 || ! "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Usage: $0 <x.y.z> <output-directory>" >&2
  exit 2
fi
version="$1"
mkdir -p "$2"
output="$(cd "$2" && pwd)"
cd "$(dirname "$0")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

targets=()
build() {
  local target="$1" arch="$2" tuning="${3:-}"
  local archive="nexroute-direct-dns_${version}_linux-${target}.tar.gz"
  local -a options=(GOOS=linux "GOARCH=$arch" CGO_ENABLED=0)
  if [[ -n "$tuning" ]]; then
    options+=("$tuning")
  fi
  # Do not let a caller's cross-compiler tuning affect another target.
  env -u GOARM -u GO386 -u GOAMD64 -u GOMIPS -u GOMIPS64 -u GOEXPERIMENT \
    "${options[@]}" go build -trimpath -ldflags '-s -w' -o "$tmp/nexroute-direct-dns" .
  chmod 0755 "$tmp/nexroute-direct-dns"
  file "$tmp/nexroute-direct-dns"
  tar -C "$tmp" -czf "$tmp/$archive" nexroute-direct-dns
  test -s "$tmp/$archive"
  targets+=("$archive")
}

build amd64 amd64 GOAMD64=v1
build 386 386 GO386=sse2
build arm64 arm64
build armv5 arm GOARM=5
build armv6 arm GOARM=6
build armv7 arm GOARM=7
build mips-softfloat mips GOMIPS=softfloat
build mipsle-softfloat mipsle GOMIPS=softfloat
build mips64-softfloat mips64 GOMIPS64=softfloat
build mips64le-softfloat mips64le GOMIPS64=softfloat
build riscv64 riscv64
build loong64 loong64

(
  cd "$tmp"
  sha256sum "${targets[@]}" > DIRECT-DNS-SHA256SUMS
  sha256sum -c DIRECT-DNS-SHA256SUMS
)
# Publish only after every cross-build has succeeded.
for asset in "${targets[@]}" DIRECT-DNS-SHA256SUMS; do
  mv "$tmp/$asset" "$output/$asset"
done
