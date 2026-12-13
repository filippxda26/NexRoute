#!/bin/sh
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
mkdir "$tmp/assets" "$tmp/payload"
printf '2.1.6\n' > "$tmp/assets/version"
for target in amd64 386 arm64 armv5 armv6 armv7 mips-softfloat mipsle-softfloat mips64-softfloat mips64le-softfloat riscv64 loong64; do
    printf '%s\n' "$target" > "$tmp/payload/nexroute-direct-dns"
    tar -czf "$tmp/assets/nexroute-direct-dns_2.1.6_linux-$target.tar.gz" -C "$tmp/payload" nexroute-direct-dns
done
(cd "$tmp/assets" && sha256sum ./*.tar.gz | sed 's#  \./#  #' > DIRECT-DNS-SHA256SUMS)
for pair in x86_64:amd64 i386_pentium4:386 aarch64_cortex-a53:arm64 arm_cortex-a7_neon-vfpv4:armv7 armv6:armv6 arm_arm926ej-s:armv5 mips_24kc:mips-softfloat mipsel_24kc:mipsle-softfloat mips64_generic:mips64-softfloat mips64el_generic:mips64le-softfloat riscv64_generic:riscv64 loongarch64_generic:loong64; do
    ./select-helper.sh "${pair%:*}" "$tmp/assets" "$tmp/selected"
    test "$(cat "$tmp/selected")" = "${pair#*:}"
    test -x "$tmp/selected"
done
printf 'keep\n' > "$tmp/selected"
if ./select-helper.sh unsupported "$tmp/assets" "$tmp/selected"; then exit 1; fi
printf 'bad\n' > "$tmp/assets/nexroute-direct-dns_2.1.6_linux-amd64.tar.gz"
if ./select-helper.sh x86_64 "$tmp/assets" "$tmp/selected"; then exit 1; fi
test "$(cat "$tmp/selected")" = keep
echo "Native helper selection tests passed"
