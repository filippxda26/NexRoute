#!/bin/sh
# Select exactly one prebuilt helper for the target APK architecture.
set -eu
if [ "$#" = 2 ] && [ "$1" = "--target" ]; then
    arch=$2
    target_only=1
else
    [ "$#" = 3 ] || { echo "Usage: $0 <apk-arch> <asset-dir> <destination> | --target <arch>" >&2; exit 2; }
    arch=$1
    assets=$2
    dest=$3
    target_only=0
fi
case "$arch" in
    x86_64) target=amd64 ;;
    i386_pentium4|x86) target=386 ;;
    aarch64|aarch64_*) target=arm64 ;;
    arm_cortex-a*|armv7*|armhf) target=armv7 ;;
    armv6*|arm_arm1176jzf-s_vfp) target=armv6 ;;
    armv5*|arm_arm926ej-s) target=armv5 ;;
    mipsel|mipsel_*) target=mipsle-softfloat ;;
    mips|mips_*) target=mips-softfloat ;;
    mips64el|mips64el_*) target=mips64le-softfloat ;;
    mips64|mips64_*) target=mips64-softfloat ;;
    riscv64|riscv64_*) target=riscv64 ;;
    loongarch64|loongarch64_*) target=loong64 ;;
    *) echo "Unsupported native DNS architecture: $arch" >&2; exit 1 ;;
esac
if [ "$target_only" = 1 ]; then printf '%s\n' "$target"; exit 0; fi
version=$(cat "$assets/version")
case "$version" in
    ""|*[!0-9.]*) echo "Invalid helper version" >&2; exit 1 ;;
esac
archive="nexroute-direct-dns_${version}_linux-${target}.tar.gz"
# A missing or corrupt archive must not replace an existing helper.
(cd "$assets" && awk -v file="$archive" '$2 == file { print; n++ } END { if (n != 1) exit 1 }' DIRECT-DNS-SHA256SUMS > /dev/null)
(cd "$assets" && awk -v file="$archive" '$2 == file { print }' DIRECT-DNS-SHA256SUMS | sha256sum -c -)
mkdir -p "$(dirname "$dest")"
tmp=$(mktemp -d "$(dirname "$dest")/.select.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
tar -xzf "$assets/$archive" -C "$tmp" nexroute-direct-dns
[ -s "$tmp/nexroute-direct-dns" ]
chmod 0755 "$tmp/nexroute-direct-dns"
mv -f "$tmp/nexroute-direct-dns" "$dest"
