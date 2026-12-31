#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<EOF
Usage: $(basename "$0") <version> [output-directory]

Build NexRoute IPK and APK packages and the other files of its release: install.sh,
release.json and SHA256SUMS. The version must use x.y.z format.

INSTALL_COMMAND, when set, goes into release.json as install_command: the release installs
only with that command, and the Components tab shows it instead of installing the release.
NEXROUTE_ALL_IN_ONE=1 also builds an APK with the LuCI app, Russian translation
and native DNS. Set NEXROUTE_ALL_IN_ONE_ARCH to the exact OpenWrt APK architecture
or a space-separated list (e.g. "aarch64_cortex-a53 x86_64") to build one compact
APK per architecture. Without it, the legacy universal APK contains every helper
archive and requires much more router storage.
Compact all-in-one APKs include both native DNS binaries. NEXROUTE_BUILD_IPMATCH=1
also builds separate IPMatch IPK/APK packages for legacy split installations;
NEXROUTE_IPMATCH_ARCHES selects exact OpenWrt arches.
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

if (( $# < 1 || $# > 2 )); then
  usage >&2
  exit 2
fi

RELEASE_VERSION="$1"
OUTPUT_DIR="${2:-$ROOT_DIR/dist/release-final}"

if [[ ! "$RELEASE_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Expected release version in the form x.y.z" >&2
  exit 2
fi
APK_INTERNAL_VERSION="$RELEASE_VERSION"

BUILD_DIR="${BUILD_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/nexroute/build}"
SDK_CACHE_DIR="${SDK_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/nexroute/openwrt-sdk}"
SDK_DIR="${SDK_DIR:-$SDK_CACHE_DIR/extracted}"
IPK_SDK_URL="${IPK_SDK_URL:-https://downloads.openwrt.org/releases/24.10.6/targets/x86/64/openwrt-sdk-24.10.6-x86-64_gcc-13.3.0_musl.Linux-x86_64.tar.zst}"
# APK packaging only needs the release-matched host apk, not a cross-compiler.
# ImageBuilder ships it to install APK packages; keep APK_SDK_URL as the override
# and the extracted/apk layout used by both signing workflows.
APK_SDK_URL="${APK_SDK_URL:-https://downloads.openwrt.org/releases/25.12.5/targets/x86/64/openwrt-imagebuilder-25.12.5-x86-64.Linux-x86_64.tar.zst}"

BACKEND_DESCRIPTION="Rule-based traffic routing for OpenWrt"
APP_DESCRIPTION="Web interface for NexRoute"
I18N_DESCRIPTION="Translation for luci-app-nexroute - Русский (Russian)"
MAINTAINER="ushan0v <ushan0v@users.noreply.github.com>"
PROJECT_URL="https://github.com/filippxda26/NexRoute"
uc_constant() {
  sed -n "s/^[[:space:]]*\(const[[:space:]]\{1,\}\)\{0,1\}$2[[:space:]]*[:=][[:space:]]*\"\([^\"]*\)\".*/\2/p" "$ROOT_DIR/nexroute/files/usr/lib/$1"
}
SB_REQUIRED_VERSION="$(uc_constant core/constants.uc SB_REQUIRED_VERSION)"
MIN_CONFIG_VERSION="$(uc_constant config/migration.uc MIN_CONFIG_VERSION)"
if [[ ! "$SB_REQUIRED_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+-r[0-9]+$ ]] ||
  [[ ! "$MIN_CONFIG_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Cannot read SB_REQUIRED_VERSION or MIN_CONFIG_VERSION from the sources" >&2
  exit 1
fi
# NexRoute runs only on its own core. A 1.0.x updater installs luci-app-nexroute and nexroute by
# file and never the core: this dependency makes that fail before anything changes.
# APK says ip: apk refuses ip-tiny beside ip-full, yet takes it for ip; opkg takes ip-full for ip
BACKEND_DEPENDS_IPK="libc, ca-bundle, ucode, ucode-mod-fs, ucode-mod-resolv, ucode-mod-socket, ucode-mod-ubus, ucode-mod-uloop, ucode-mod-uci, uclient-fetch, kmod-nft-tproxy, nftables, kmod-nft-nat, ip-tiny, sing-box-NexRoute (>= ${SB_REQUIRED_VERSION})"
BACKEND_DEPENDS_APK="!forkop !luci-app-forkop !luci-i18n-forkop-ru ca-bundle ip kmod-nft-nat kmod-nft-tproxy libc nftables uclient-fetch ucode ucode-mod-fs ucode-mod-resolv ucode-mod-socket ucode-mod-ubus ucode-mod-uci ucode-mod-uloop sing-box-NexRoute>=${SB_REQUIRED_VERSION}"
# The app calls the backend's ubus object, so it needs a backend at least as new;
# the feed Makefile's DEPENDS cannot express a version.
APP_DEPENDS_IPK="libc, luci-base, nexroute (>= ${RELEASE_VERSION})"
APP_DEPENDS_APK="libc luci-base nexroute>=${RELEASE_VERSION}"

ensure_host_deps() {
  local missing=()
  local commands=(
    curl
    fakeroot
    file
    flock
    gcc
    git
    make
    patch
    perl
    sha256sum
    tar
    unshare
    zstd
  )

  for cmd in "${commands[@]}"; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      missing+=("$cmd")
    fi
  done

  if (( ${#missing[@]} > 0 )); then
    echo "Missing build dependencies: ${missing[*]}" >&2
    exit 1
  fi

  if ! unshare -r true >/dev/null 2>&1; then
    echo "Unprivileged user namespaces are required to build APK packages" >&2
    exit 1
  fi
}

download_sdk_archive() {
  local url="$1"
  local archive_path="$SDK_CACHE_DIR/$(basename "$url")"

  mkdir -p "$SDK_CACHE_DIR"
  if [[ ! -f "$archive_path" ]]; then
    echo "Downloading SDK: $url" >&2
    curl --fail --location --retry 3 --output "$archive_path.part" "$url"
    mv "$archive_path.part" "$archive_path"
  fi

  printf '%s\n' "$archive_path"
}

extract_sdk() {
  local kind="$1"
  local archive_path="$2"
  local sdk_url="$3"
  local destination="$SDK_DIR/$kind"
  local marker_file="$destination/.nexroute-sdk-url"
  local temp_dir
  local extracted_root

  mkdir -p "$SDK_DIR"
  if [[ -d "$destination" && -f "$marker_file" ]] && [[ "$(cat "$marker_file")" == "$sdk_url" ]]; then
    printf '%s\n' "$destination"
    return 0
  fi

  rm -rf "$destination"
  temp_dir="$(mktemp -d "$SDK_DIR/.${kind}.XXXXXX")"
  trap 'rm -rf -- "$temp_dir"' EXIT
  tar --zstd -xf "$archive_path" -C "$temp_dir"
  extracted_root="$(find "$temp_dir" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
  mv "$extracted_root" "$destination"
  printf '%s\n' "$sdk_url" > "$marker_file"
  rmdir "$temp_dir" 2>/dev/null || true
  trap - EXIT

  printf '%s\n' "$destination"
}

ensure_po2lmo() {
  local ipk_sdk_dir="$1"
  local po2lmo_bin="$ipk_sdk_dir/staging_dir/hostpkg/bin/po2lmo"
  local luci_src_dir="$ipk_sdk_dir/feeds/luci/modules/luci-base/src"

  if [[ -x "$po2lmo_bin" ]]; then
    printf '%s\n' "$po2lmo_bin"
    return 0
  fi

  (
    cd "$ipk_sdk_dir"
    if [[ ! -f "$luci_src_dir/po2lmo.c" ]]; then
      rm -rf feeds/luci
      ./scripts/feeds update luci >&2
    fi
  )

  if [[ ! -f "$luci_src_dir/po2lmo" ]]; then
    make -C "$luci_src_dir" po2lmo >&2
  fi

  printf '%s\n' "$luci_src_dir/po2lmo"
}

make_dir() {
  mkdir -p "$1"
}

normalize_package_root_modes() {
  local package_root="$1"

  find "$package_root" -type d -exec chmod 0755 {} +
  find "$package_root" -type f -exec chmod 0644 {} +
  if [[ -n "$(find "$package_root" \( -type d ! -perm 0755 -o -type f ! -perm 0644 \) -print -quit)" ]]; then
    echo "Cannot set package file modes in $package_root; use a native Linux BUILD_DIR" >&2
    exit 1
  fi
}

build_backend_root() {
  local output_root="$1"

  rm -rf "$output_root"
  make_dir "$output_root/etc/init.d"
  make_dir "$output_root/etc/config"
  make_dir "$output_root/usr/bin"
  make_dir "$output_root/usr/lib/nexroute"
  make_dir "$output_root/usr/share/nexroute"
  make_dir "$output_root/usr/share/nftables.d/chain-pre/input"
  make_dir "$output_root/lib/upgrade/keep.d"

  install -m 0755 "$ROOT_DIR/nexroute/files/etc/init.d/nexroute" "$output_root/etc/init.d/nexroute"
  install -m 0755 "$ROOT_DIR/nexroute/files/etc/init.d/nexroute-state" "$output_root/etc/init.d/nexroute-state"
  install -m 0644 "$ROOT_DIR/nexroute/files/etc/config/nexroute" "$output_root/etc/config/nexroute"
  install -m 0644 "$ROOT_DIR/nexroute/files/etc/config/nexroute" "$output_root/usr/share/nexroute/default-config"
  install -m 0755 "$ROOT_DIR/nexroute/files/usr/bin/nexroute" "$output_root/usr/bin/nexroute"
  cp -a "$ROOT_DIR/nexroute/files/usr/lib/." "$output_root/usr/lib/nexroute/"
  install -m 0644 "$ROOT_DIR/nexroute/files/usr/share/nftables.d/chain-pre/input/nexroute.nft" \
    "$output_root/usr/share/nftables.d/chain-pre/input/nexroute.nft"
  install -m 0644 "$ROOT_DIR/nexroute/files/lib/upgrade/keep.d/nexroute" "$output_root/lib/upgrade/keep.d/nexroute"

  sed -i -e "s/__COMPILED_VERSION_VARIABLE__/${RELEASE_VERSION}/g" \
    "$output_root/usr/lib/nexroute/core/constants.uc"

  normalize_package_root_modes "$output_root"
  chmod 0755 "$output_root/etc/init.d/nexroute" "$output_root/etc/init.d/nexroute-state" "$output_root/usr/bin/nexroute"
}

build_app_root() {
  local output_root="$1"

  rm -rf "$output_root"
  make_dir "$output_root/www"

  cp -a "$ROOT_DIR/luci-app-nexroute/htdocs/." "$output_root/www/"
  cp -a "$ROOT_DIR/luci-app-nexroute/root/." "$output_root/"
  sed -i -e "s/__COMPILED_VERSION_VARIABLE__/${RELEASE_VERSION}/g" \
    "$output_root/www/luci-static/resources/view/nexroute/main.js"

  normalize_package_root_modes "$output_root"
  chmod 0755 "$output_root/www/cgi-bin/nexroute-client"
  find "$output_root/etc/uci-defaults" -type f -exec chmod 0755 {} + 2>/dev/null || true
}

build_i18n_root() {
  local output_root="$1"
  local po2lmo_bin="$2"
  local lmo_path="$output_root/usr/lib/lua/luci/i18n/nexroute.ru.lmo"

  rm -rf "$output_root"
  make_dir "$output_root/etc/uci-defaults"
  make_dir "$(dirname "$lmo_path")"

  cat > "$output_root/etc/uci-defaults/luci-i18n-nexroute-ru" <<'EOF'
uci set luci.languages.ru='Русский (Russian)'; uci commit luci
EOF

  "$po2lmo_bin" "$ROOT_DIR/luci-app-nexroute/po/ru/nexroute.po" "$lmo_path"

  normalize_package_root_modes "$output_root"
  find "$output_root/etc/uci-defaults" -type f -exec chmod 0755 {} + 2>/dev/null || true
}

generate_apk_metadata_files() {
  local package_name="$1"
  local package_root="$2"
  local conffile_path="${3:-}"
  local list_file="$package_root/lib/apk/packages/${package_name}.list"

  make_dir "$(dirname "$list_file")"
  (
    cd "$package_root"
    find . -type f ! -path './lib/apk/packages/*' | LC_ALL=C sort | sed 's#^\./#/#'
  ) > "$list_file"

  if [[ -n "$conffile_path" ]]; then
    local conffiles_file="$package_root/lib/apk/packages/${package_name}.conffiles"
    local conffiles_static_file="$package_root/lib/apk/packages/${package_name}.conffiles_static"
    local hash_value

    hash_value="$(sha256sum "$package_root$conffile_path" | awk '{print $1}')"
    printf '%s\n' "$conffile_path" > "$conffiles_file"
    printf '%s %s\n' "$conffile_path" "$hash_value" > "$conffiles_static_file"
  fi
}

installed_size_bytes() {
  du -sk "$1" | awk '{print $1 * 1024}'
}

write_backend_ipk_control() {
  local control_dir="$1"
  local installed_size="$2"

  rm -rf "$control_dir"
  make_dir "$control_dir"

  cat > "$control_dir/control" <<EOF
Package: nexroute
Version: ${RELEASE_VERSION}
Conflicts: forkop, luci-app-forkop, luci-i18n-forkop-ru
Depends: ${BACKEND_DEPENDS_IPK}
License: GPL-2.0-or-later
Section: net
URL: ${PROJECT_URL}
Maintainer: ${MAINTAINER}
Architecture: all
Installed-Size: ${installed_size}
Description: ${BACKEND_DESCRIPTION}
EOF

  cat > "$control_dir/conffiles" <<'EOF'
/etc/config/nexroute
EOF

  cat > "$control_dir/postinst" <<'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
NEXROUTE_LIB=/usr/lib/nexroute ucode -L /usr/lib/nexroute /usr/lib/nexroute/config/migration.uc migrate || exit $?
NEXROUTE_BYTECODE_VALIDATION_TTL=0 /usr/bin/nexroute package_postinst
EOF

  cat > "$control_dir/prerm" <<'EOF'
#!/usr/bin/ucode

if (getenv("IPKG_INSTROOT") == null || getenv("IPKG_INSTROOT") == "")
	system("/usr/bin/nexroute package_prerm " + (ARGV[0] || "") + " >/dev/null 2>&1");

exit(0);
EOF

  chmod 0755 "$control_dir/postinst" "$control_dir/prerm"
}

write_app_ipk_control() {
  local control_dir="$1"
  local installed_size="$2"

  rm -rf "$control_dir"
  make_dir "$control_dir"

  cat > "$control_dir/control" <<EOF
Package: luci-app-nexroute
Version: ${RELEASE_VERSION}
Depends: ${APP_DEPENDS_IPK}
License: GPL-2.0-or-later
Section: luci
URL: ${PROJECT_URL}
Maintainer: ${MAINTAINER}
Architecture: all
Installed-Size: ${installed_size}
Description: ${APP_DESCRIPTION}
EOF

  cat > "$control_dir/postinst" <<'EOF'
#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_postinst $0 $@
EOF

  cat > "$control_dir/prerm" <<'EOF'
#!/bin/sh
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
[ -n "${IPKG_INSTROOT}" ] || /usr/bin/nexroute luci_prerm >/dev/null 2>&1 || true
default_prerm $0 $@
EOF

  chmod 0755 "$control_dir/postinst" "$control_dir/prerm"
}

write_i18n_ipk_control() {
  local control_dir="$1"
  local installed_size="$2"

  rm -rf "$control_dir"
  make_dir "$control_dir"

  cat > "$control_dir/control" <<EOF
Package: luci-i18n-nexroute-ru
Version: ${RELEASE_VERSION}
Depends: libc, luci-app-nexroute (>= ${RELEASE_VERSION})
License: GPL-2.0-or-later
Section: luci
URL: ${PROJECT_URL}
Maintainer: ${MAINTAINER}
Architecture: all
Installed-Size: ${installed_size}
Description: ${I18N_DESCRIPTION}
EOF

  cat > "$control_dir/postinst" <<'EOF'
#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_postinst $0 $@
EOF

  cat > "$control_dir/prerm" <<'EOF'
#!/bin/sh
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_prerm $0 $@
EOF

  chmod 0755 "$control_dir/postinst" "$control_dir/prerm"
}

build_ipk_package() {
  local ipkg_build_bin="$1"
  local package_name="$2"
  local data_root="$3"
  local control_root="$4"
  local output_file="$5"
  local package_arch="${6:-all}"
  local build_dir="$BUILD_DIR/manual/ipk-${package_name}"
  local package_root="$build_dir/pkg"
  local built_file

  rm -rf "$build_dir"
  make_dir "$package_root/CONTROL"

  cp -a "$data_root/." "$package_root/"
  cp -a "$control_root/." "$package_root/CONTROL/"

  rm -f "$output_file"
  fakeroot sh -c '
    chown -R 0:0 "$1"
    exec "$2" "$1" "$3"
  ' sh "$package_root" "$ipkg_build_bin" "$build_dir" >/dev/null

  built_file="$build_dir/${package_name}_${RELEASE_VERSION}_${package_arch}.ipk"
  [ -f "$built_file" ] || {
    echo "Expected IPK artifact not found: $built_file" >&2
    exit 1
  }

  mv "$built_file" "$output_file"
}

write_backend_apk_scripts() {
  local scripts_dir="$1"

  rm -rf "$scripts_dir"
  make_dir "$scripts_dir"

  cat > "$scripts_dir/backend-pre-install.sh" <<'EOF'
#!/usr/bin/ucode
exit(0);
EOF

  cat > "$scripts_dir/backend-post-install.sh" <<'EOF'
#!/usr/bin/ucode
if (getenv("IPKG_INSTROOT") == null || getenv("IPKG_INSTROOT") == "")
    exit(system("NEXROUTE_LIB=/usr/lib/nexroute ucode -L /usr/lib/nexroute /usr/lib/nexroute/config/migration.uc migrate && NEXROUTE_BYTECODE_VALIDATION_TTL=0 /usr/bin/nexroute package_postinst"));
exit(0);
EOF

  cat > "$scripts_dir/backend-pre-deinstall.sh" <<'EOF'
#!/usr/bin/ucode

if (getenv("IPKG_INSTROOT") == null || getenv("IPKG_INSTROOT") == "")
	system("/usr/bin/nexroute package_prerm remove >/dev/null 2>&1");

exit(0);
EOF

  cat > "$scripts_dir/backend-pre-upgrade.sh" <<'EOF'
#!/usr/bin/ucode
if (getenv("IPKG_INSTROOT") == null || getenv("IPKG_INSTROOT") == "")
    exit(system("/usr/bin/nexroute package_prerm upgrade >/dev/null 2>&1"));
exit(0);
EOF

  cat > "$scripts_dir/backend-post-upgrade.sh" <<'EOF'
#!/usr/bin/ucode
if (getenv("IPKG_INSTROOT") == null || getenv("IPKG_INSTROOT") == "")
    exit(system("NEXROUTE_LIB=/usr/lib/nexroute ucode -L /usr/lib/nexroute /usr/lib/nexroute/config/migration.uc migrate && NEXROUTE_BYTECODE_VALIDATION_TTL=0 /usr/bin/nexroute package_postinst"));
exit(0);
EOF

  chmod 0755 "$scripts_dir"/backend-*.sh
}

write_app_apk_scripts() {
  local scripts_dir="$1"

  make_dir "$scripts_dir"

  cat > "$scripts_dir/app-pre-install.sh" <<'EOF'
#!/bin/sh
exit 0
EOF

  cat > "$scripts_dir/app-post-install.sh" <<'EOF'
#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
export root="${IPKG_INSTROOT}"
export pkgname="luci-app-nexroute"
add_group_and_user
default_postinst
EOF

  cat > "$scripts_dir/app-pre-deinstall.sh" <<'EOF'
#!/bin/sh
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
export root="${IPKG_INSTROOT}"
export pkgname="luci-app-nexroute"
[ -n "${IPKG_INSTROOT}" ] || /usr/bin/nexroute luci_prerm >/dev/null 2>&1 || true
default_prerm
exit 0
EOF

  cat > "$scripts_dir/app-pre-upgrade.sh" <<'EOF'
#!/bin/sh
exit 0
EOF

  cat > "$scripts_dir/app-post-upgrade.sh" <<'EOF'
#!/bin/sh
export PKG_UPGRADE=1
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
export root="${IPKG_INSTROOT}"
export pkgname="luci-app-nexroute"
add_group_and_user
default_postinst
EOF

  chmod 0755 "$scripts_dir"/app-*.sh
}

write_i18n_apk_scripts() {
  local scripts_dir="$1"

  make_dir "$scripts_dir"

  cat > "$scripts_dir/i18n-pre-install.sh" <<'EOF'
#!/bin/sh
exit 0
EOF

  cat > "$scripts_dir/i18n-post-install.sh" <<'EOF'
#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
export root="${IPKG_INSTROOT}"
export pkgname="luci-i18n-nexroute-ru"
add_group_and_user
default_postinst
EOF

  cat > "$scripts_dir/i18n-pre-deinstall.sh" <<'EOF'
#!/bin/sh
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
export root="${IPKG_INSTROOT}"
export pkgname="luci-i18n-nexroute-ru"
default_prerm
EOF

  cat > "$scripts_dir/i18n-pre-upgrade.sh" <<'EOF'
#!/bin/sh
exit 0
EOF

  cat > "$scripts_dir/i18n-post-upgrade.sh" <<'EOF'
#!/bin/sh
export PKG_UPGRADE=1
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s ${IPKG_INSTROOT}/lib/functions.sh ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
export root="${IPKG_INSTROOT}"
export pkgname="luci-i18n-nexroute-ru"
add_group_and_user
default_postinst
EOF

  chmod 0755 "$scripts_dir"/i18n-*.sh
}

build_apk_package() {
  local apk_bin="$1"
  local package_name="$2"
  local package_version="$3"
  local description="$4"
  local depends="$5"
  local files_root="$6"
  local scripts_dir="$7"
  local script_prefix="$8"
  local output_file="$9"
  local temp_root="$BUILD_DIR/manual/${package_name}.apk-root"
  local temp_scripts="$BUILD_DIR/manual/${package_name}.apk-scripts"
  local maintainer="${10}"
  local package_arch="${NEXROUTE_APK_ARCH:-noarch}"

  rm -rf "$temp_root" "$temp_scripts"
  cp -a "$files_root" "$temp_root"
  cp -a "$scripts_dir" "$temp_scripts"

  unshare -r sh -c '
    chown -R 0:0 "$1" "$2"
    shift 2
    exec "$@"
  ' sh "$temp_root" "$temp_scripts" \
    "$apk_bin" mkpkg \
    --files "$temp_root" \
    --output "$output_file" \
    -I "name:${package_name}" \
    -I "version:${package_version}" \
    -I "description:${description}" \
    -I "arch:${package_arch}" \
    -I "license:GPL-2.0-or-later" \
    -I "origin:nexroute" \
    -I "maintainer:${maintainer}" \
    -I "url:${PROJECT_URL}" \
    -I "depends:${depends}" \
    -s "pre-install:${temp_scripts}/${script_prefix}-pre-install.sh" \
    -s "post-install:${temp_scripts}/${script_prefix}-post-install.sh" \
    -s "pre-deinstall:${temp_scripts}/${script_prefix}-pre-deinstall.sh" \
    -s "pre-upgrade:${temp_scripts}/${script_prefix}-pre-upgrade.sh" \
    -s "post-upgrade:${temp_scripts}/${script_prefix}-post-upgrade.sh" \
    "${@:11}"
}

verify_ipk_metadata() {
  local package_file="$1"
  local expected_package="$2"
  local expected_version="$3"
  local tmp_dir

  tmp_dir="$(mktemp -d)"
  tar -xzf "$package_file" -C "$tmp_dir"
  tar -xzf "$tmp_dir/control.tar.gz" -C "$tmp_dir"
  grep -q "^Package: ${expected_package}$" "$tmp_dir/control"
  grep -q "^Version: ${expected_version}$" "$tmp_dir/control"
  case "$expected_package" in
    nexroute)
      grep -q "^Depends: .*sing-box-NexRoute (>= ${SB_REQUIRED_VERSION})" "$tmp_dir/control"
      ;;
    luci-app-nexroute) grep -q "^Depends: .*nexroute (>= ${expected_version})" "$tmp_dir/control" ;;
    luci-i18n-nexroute-ru) grep -q "^Depends: .*luci-app-nexroute (>= ${expected_version})" "$tmp_dir/control" ;;
  esac
  rm -rf "$tmp_dir"
}

verify_apk_metadata() {
  local apk_bin="$1"
  local package_file="$2"
  local expected_package="$3"
  local expected_version="$4"
  local dump_file

  dump_file="$(mktemp)"
  "$apk_bin" adbdump "$package_file" > "$dump_file"
  grep -q "^  name: ${expected_package}$" "$dump_file"
  grep -q "^  version: ${expected_version}$" "$dump_file"
  case "$expected_package" in
    nexroute)
      grep -q "^[[:space:]]*- sing-box-NexRoute>=${SB_REQUIRED_VERSION}$" "$dump_file"
      ;;
    luci-app-nexroute) grep -q "^[[:space:]]*- nexroute>=${expected_version}$" "$dump_file" ;;
    luci-i18n-nexroute-ru) grep -q "^[[:space:]]*- luci-app-nexroute>=${expected_version}$" "$dump_file" ;;
  esac
  rm -f "$dump_file"
}

# Optional monolithic APK, kept separate from the legacy split update assets.
build_all_in_one_apk() {
  local apk_bin="$1" backend_root="$2" app_root="$3" i18n_root="$4" scripts_dir="$5" output_dir="$6"
  local combined="$BUILD_DIR/manual/all-in-one-root"
  local assets="$combined/usr/share/nexroute-direct-dns"
  local hooks="$assets/hooks"
  local selected="$combined/usr/lib/nexroute-direct-dns/selected"
  local arch="${7:-}"
  local package_file="$output_dir/nexroute_${RELEASE_VERSION}.apk"
  local staged="$BUILD_DIR/manual/native-helper-assets"
  local provides="luci-app-nexroute=${RELEASE_VERSION} luci-i18n-nexroute-ru=${RELEASE_VERSION}"
  local replaces="luci-app-nexroute luci-i18n-nexroute-ru"

  if [[ -n "$arch" ]]; then
    [[ "$arch" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo "Invalid APK architecture: $arch" >&2; return 1; }
    package_file="$output_dir/nexroute_${RELEASE_VERSION}_${arch}.apk"
  fi

  rm -rf "$combined"
  make_dir "$combined"
  cp -a "$backend_root/." "$app_root/." "$i18n_root/." "$combined/"
  # The combined package owns these files; do not retain split package lists.
  rm -rf "$combined/lib/apk/packages"
  mkdir -p "$hooks"
  cp "$scripts_dir"/backend-*.sh "$hooks/"
  if [[ -n "$arch" ]]; then
    # Select and verify the helper at build time, outside the package root.
    # The resulting executable is an APK-owned file, not an extracted duplicate.
    rm -rf "$staged"
    mkdir -p "$staged"
    ln -s "$output_dir"/nexroute-direct-dns_"$RELEASE_VERSION"_linux-*.tar.gz "$staged/"
    cp "$output_dir/DIRECT-DNS-SHA256SUMS" "$staged/"
    printf '%s\n' "$RELEASE_VERSION" > "$staged/version"
    "$ROOT_DIR/tools/direct-dns/select-helper.sh" "$arch" "$staged" "$combined/usr/bin/nexroute-direct-dns"
    "$ROOT_DIR/tools/direct-dns/build-ipmatch-router.sh" "$arch" "$combined/usr/bin/nexroute-direct-dns-ipmatch"
    provides="$provides nexroute-direct-dns-ipmatch=${RELEASE_VERSION}"
    replaces="$replaces nexroute-direct-dns-ipmatch"
    rm -rf "$staged"
  else
    mkdir -p "$selected"
    cp "$output_dir"/nexroute-direct-dns_"$RELEASE_VERSION"_linux-*.tar.gz "$assets/"
    cp "$output_dir/DIRECT-DNS-SHA256SUMS" "$assets/"
    install -m 0755 "$ROOT_DIR/tools/direct-dns/select-helper.sh" "$assets/select-helper.sh"
    ln -s ../lib/nexroute-direct-dns/selected/nexroute-direct-dns "$combined/usr/bin/nexroute-direct-dns"
    printf '%s\n' "$RELEASE_VERSION" > "$assets/version"
  fi

  cp "$scripts_dir/backend-pre-install.sh" "$scripts_dir/combined-pre-install.sh"
  cp "$scripts_dir/backend-pre-upgrade.sh" "$scripts_dir/combined-pre-upgrade.sh"
  cat > "$scripts_dir/combined-post-install.sh" <<'EOF'
#!/bin/sh
set -e
[ -z "${IPKG_INSTROOT:-}" ] || exit 0
assets=/usr/share/nexroute-direct-dns
if [ -L /usr/bin/nexroute-direct-dns ]; then
    arch=$(cat /etc/apk/arch 2>/dev/null || apk --print-arch)
    "$assets/select-helper.sh" "$arch" "$assets" /usr/lib/nexroute-direct-dns/selected/nexroute-direct-dns
else
    [ -x /usr/bin/nexroute-direct-dns ]
fi
"$assets/hooks/backend-post-install.sh"
# Remove the unowned executable left by an older universal installation.
if [ ! -L /usr/bin/nexroute-direct-dns ]; then
    rm -f /usr/lib/nexroute-direct-dns/selected/nexroute-direct-dns
fi
# Execute the same LuCI defaults as the split packages, without enabling the
# backend service on a fresh install through default_postinst's init handling.
for script in /etc/uci-defaults/50_luci-nexroute /etc/uci-defaults/luci-i18n-nexroute-ru; do
    [ -f "$script" ] || continue
    (cd /etc/uci-defaults && sh "$script") && rm -f "$script"
done
exit 0
EOF
  cp "$scripts_dir/combined-post-install.sh" "$scripts_dir/combined-post-upgrade.sh"
  cat > "$scripts_dir/combined-pre-deinstall.sh" <<'EOF'
#!/bin/sh
[ -z "${IPKG_INSTROOT:-}" ] || exit 0
/usr/share/nexroute-direct-dns/hooks/backend-pre-deinstall.sh
rm -f /usr/lib/nexroute-direct-dns/selected/nexroute-direct-dns
exit 0
EOF
  chmod 0755 "$scripts_dir"/combined-*.sh
  generate_apk_metadata_files "nexroute" "$combined" "/etc/config/nexroute"
  NEXROUTE_APK_ARCH="${arch:-noarch}" build_apk_package "$apk_bin" "nexroute" "$APK_INTERNAL_VERSION" \
    "$BACKEND_DESCRIPTION (with LuCI, Russian translation and native DNS)" \
    "$BACKEND_DEPENDS_APK luci-base conntrack" "$combined" "$scripts_dir" combined \
    "$package_file" "$MAINTAINER" \
    -I "provides:$provides" \
    -I "replaces:$replaces"
  verify_apk_metadata "$apk_bin" "$package_file" nexroute "$APK_INTERNAL_VERSION"
  local dump="$BUILD_DIR/manual/combined-metadata.txt"
  "$apk_bin" adbdump "$package_file" > "$dump"
  grep -Fq "luci-app-nexroute=${RELEASE_VERSION}" "$dump"
  grep -Fq "luci-i18n-nexroute-ru=${RELEASE_VERSION}" "$dump"
  grep -Fq "nexroute-direct-dns" "$dump"
  test -s "$combined/www/luci-static/resources/view/nexroute/main.js"
  test -s "$combined/usr/lib/lua/luci/i18n/nexroute.ru.lmo"
  if [[ -n "$arch" ]]; then
    grep -Fxq "  arch: $arch" "$dump"
    test -x "$combined/usr/bin/nexroute-direct-dns"
    test ! -L "$combined/usr/bin/nexroute-direct-dns"
    test -x "$combined/usr/bin/nexroute-direct-dns-ipmatch"
    test ! -L "$combined/usr/bin/nexroute-direct-dns-ipmatch"
    grep -Fq "name: nexroute-direct-dns-ipmatch" "$dump"
    test -z "$(find "$assets" -name '*.tar.gz' -print -quit)"
  else
    test -L "$combined/usr/bin/nexroute-direct-dns"
    (cd "$assets" && sha256sum -c DIRECT-DNS-SHA256SUMS)
  fi
}


# IPMatch is deliberately a separate architecture-specific package. No backend
# dependency points at it and package replacement does not restart sing-box.
build_ipmatch_packages() {
  local ipkg_build_bin="$1" apk_bin="$2" output_dir="$3" scripts_dir="$4"
  local arch target package=nexroute-direct-dns-ipmatch
  local root="$BUILD_DIR/manual/ipmatch-root" control="$BUILD_DIR/manual/ipmatch-control"
  local cache="$BUILD_DIR/manual/ipmatch-binaries"
  local default_arches="x86_64 i386_pentium4 aarch64_cortex-a53 aarch64_cortex-a72 aarch64_generic arm_cortex-a7_neon-vfpv4 arm_cortex-a9 arm_arm1176jzf-s_vfp arm_arm926ej-s mips_24kc mipsel_24kc mips64_octeon mips64el_generic riscv64_riscv64 loongarch64_generic"
  local -a arches
  read -r -a arches <<< "${NEXROUTE_IPMATCH_ARCHES:-$default_arches}"
  mkdir -p "$cache" "$scripts_dir"
  for hook in pre-install post-install pre-deinstall pre-upgrade post-upgrade; do
    printf '#!/bin/sh\nexit 0\n' > "$scripts_dir/ipmatch-$hook.sh"
    chmod 0755 "$scripts_dir/ipmatch-$hook.sh"
  done
  for arch in "${arches[@]}"; do
    [[ "$arch" =~ ^[a-zA-Z0-9_-]+$ ]] || return 1
    target="$("$ROOT_DIR/tools/direct-dns/select-helper.sh" --target "$arch")"
    if [[ ! -x "$cache/$target" ]]; then
      "$ROOT_DIR/tools/direct-dns/build-ipmatch-router.sh" "$arch" "$cache/$target"
    fi
    rm -rf "$root" "$control"
    mkdir -p "$root/usr/bin" "$control"
    install -m 0755 "$cache/$target" "$root/usr/bin/$package"
    cat > "$control/control" <<EOF
Package: $package
Version: $RELEASE_VERSION
Architecture: $arch
Depends: nexroute (>= $RELEASE_VERSION), conntrack
License: GPL-2.0-or-later
Section: net
Maintainer: $MAINTAINER
Description: Optional IP matcher for NexRoute Direct DNS
EOF
    build_ipk_package "$ipkg_build_bin" "$package" "$root" "$control" \
      "$output_dir/${package}_${RELEASE_VERSION}_${arch}.ipk" "$arch"
    verify_ipk_metadata "$output_dir/${package}_${RELEASE_VERSION}_${arch}.ipk" "$package" "$RELEASE_VERSION"
    generate_apk_metadata_files "$package" "$root"
    NEXROUTE_APK_ARCH="$arch" build_apk_package "$apk_bin" "$package" "$APK_INTERNAL_VERSION" \
      "Optional IP matcher for NexRoute Direct DNS" "nexroute>=$RELEASE_VERSION conntrack" \
      "$root" "$scripts_dir" ipmatch "$output_dir/${package}_${RELEASE_VERSION}_${arch}.apk" "$MAINTAINER"
    verify_apk_metadata "$apk_bin" "$output_dir/${package}_${RELEASE_VERSION}_${arch}.apk" "$package" "$APK_INTERNAL_VERSION"
    "$apk_bin" adbdump "$output_dir/${package}_${RELEASE_VERSION}_${arch}.apk" > "$cache/metadata"
    grep -Fxq "  arch: $arch" "$cache/metadata"
  done
}

cleanup_work_dir() {
  rm -rf "$BUILD_DIR/manual" "$BUILD_DIR/ipk-build.log"
}

# release.json is the release's manifest for install.sh and the Components tab;
# install.sh documents its fields.
write_release_files() {
  local output_dir="$1"
  local install_command=""

  if [[ -n "${INSTALL_COMMAND:-}" ]]; then
    install_command="${INSTALL_COMMAND//\\/\\\\}"
    install_command=",
  \"install_command\": \"${install_command//\"/\\\"}\""
  fi
  install -m 0644 "$ROOT_DIR/install.sh" "$output_dir/install.sh"
  cat > "$output_dir/release.json" <<EOF
{
  "schema": 1,
  "name": "nexroute",
  "version": "${RELEASE_VERSION}",
  "tag": "${RELEASE_VERSION}",
  "page": "${PROJECT_URL}/releases/tag/${RELEASE_VERSION}",
  "requires": { "sing-box-NexRoute": "${SB_REQUIRED_VERSION}" },
  "min_config_version": "${MIN_CONFIG_VERSION}"${install_command}
}
EOF
  (
    cd "$output_dir"
    sha256sum nexroute_* luci-app-nexroute_* luci-i18n-nexroute-ru_* install.sh release.json > SHA256SUMS
    if compgen -G 'nexroute-direct-dns-ipmatch_*' >/dev/null; then
      sha256sum nexroute-direct-dns-ipmatch_* >> SHA256SUMS
    fi
  )
}

print_summary() {
  local output_dir="$1"

  echo "Build root: $ROOT_DIR"
  echo "Output dir: $output_dir"
  echo "Artifacts:"
  find "$output_dir" -maxdepth 1 -type f \( -name '*.ipk' -o -name '*.apk' -o -name install.sh \
    -o -name release.json -o -name SHA256SUMS \) | sort
}

main() {
  local output_dir
  local ipk_archive
  local apk_archive
  local ipk_sdk_dir
  local apk_sdk_dir
  local po2lmo_bin
  local ipkg_build_bin
  local apk_bin
  local manual_root="$BUILD_DIR/manual"
  local backend_root="$manual_root/backend-root"
  local app_root="$manual_root/app-root"
  local i18n_root="$manual_root/i18n-root"
  local backend_control="$manual_root/backend-ipk-control"
  local app_control="$manual_root/app-ipk-control"
  local i18n_control="$manual_root/i18n-ipk-control"
  local apk_scripts="$manual_root/apk-scripts"
  local backend_size
  local app_size
  local i18n_size

  ensure_host_deps

  mkdir -p "$BUILD_DIR" "$SDK_CACHE_DIR"
  exec 9>"$SDK_CACHE_DIR/.build.lock"
  if ! flock -n 9; then
    echo "Another NexRoute package build is already running" >&2
    exit 1
  fi
  output_dir="$OUTPUT_DIR"
  mkdir -p "$output_dir"
  rm -f "$output_dir"/nexroute_* "$output_dir"/luci-app-nexroute_* "$output_dir"/luci-i18n-nexroute-ru_* \
    "$output_dir/install.sh" "$output_dir/release.json" "$output_dir/SHA256SUMS" \
    "$output_dir"/nexroute-direct-dns_*.tar.gz "$output_dir/DIRECT-DNS-SHA256SUMS" \
    "$output_dir"/nexroute-direct-dns-ipmatch_*

  ipk_archive="$(download_sdk_archive "$IPK_SDK_URL")"
  apk_archive="$(download_sdk_archive "$APK_SDK_URL")"
  ipk_sdk_dir="$(extract_sdk ipk "$ipk_archive" "$IPK_SDK_URL")"
  apk_sdk_dir="$(extract_sdk apk "$apk_archive" "$APK_SDK_URL")"

  po2lmo_bin="$(ensure_po2lmo "$ipk_sdk_dir")"
  ipkg_build_bin="$ipk_sdk_dir/scripts/ipkg-build"
  apk_bin="$apk_sdk_dir/staging_dir/host/bin/apk"
  [[ -x "$ipkg_build_bin" ]] || { echo "ipkg-build not found at $ipkg_build_bin" >&2; exit 1; }
  [[ -x "$apk_bin" ]] || { echo "apk host tool not found at $apk_bin" >&2; exit 1; }
  "$apk_bin" --version >&2 || { echo "Cannot execute host apk from $APK_SDK_URL" >&2; exit 1; }

  build_backend_root "$backend_root"
  build_app_root "$app_root"
  build_i18n_root "$i18n_root" "$po2lmo_bin"

  backend_size="$(installed_size_bytes "$backend_root")"
  app_size="$(installed_size_bytes "$app_root")"
  i18n_size="$(installed_size_bytes "$i18n_root")"

  write_backend_ipk_control "$backend_control" "$backend_size"
  write_app_ipk_control "$app_control" "$app_size"
  write_i18n_ipk_control "$i18n_control" "$i18n_size"

  # 1.0.x updaters install <name>_<version>.<ext> by exact name, and opkg reports success when it
  # skips a file whose dependencies fail; without that name they stop before downloading anything.
  build_ipk_package \
    "$ipkg_build_bin" \
    "nexroute" \
    "$backend_root" \
    "$backend_control" \
    "$output_dir/nexroute_${RELEASE_VERSION}_all.ipk"

  build_ipk_package \
    "$ipkg_build_bin" \
    "luci-app-nexroute" \
    "$app_root" \
    "$app_control" \
    "$output_dir/luci-app-nexroute_${RELEASE_VERSION}_all.ipk"

  build_ipk_package \
    "$ipkg_build_bin" \
    "luci-i18n-nexroute-ru" \
    "$i18n_root" \
    "$i18n_control" \
    "$output_dir/luci-i18n-nexroute-ru_${RELEASE_VERSION}_all.ipk"

  generate_apk_metadata_files "nexroute" "$backend_root" "/etc/config/nexroute"
  generate_apk_metadata_files "luci-app-nexroute" "$app_root"
  generate_apk_metadata_files "luci-i18n-nexroute-ru" "$i18n_root"
  write_backend_apk_scripts "$apk_scripts"
  write_app_apk_scripts "$apk_scripts"
  write_i18n_apk_scripts "$apk_scripts"

  build_apk_package \
    "$apk_bin" \
    "nexroute" \
    "$APK_INTERNAL_VERSION" \
    "$BACKEND_DESCRIPTION" \
    "$BACKEND_DEPENDS_APK" \
    "$backend_root" \
    "$apk_scripts" \
    "backend" \
    "$output_dir/nexroute_${RELEASE_VERSION}_all.apk" \
    "$MAINTAINER"

  build_apk_package \
    "$apk_bin" \
    "luci-app-nexroute" \
    "$APK_INTERNAL_VERSION" \
    "$APP_DESCRIPTION" \
    "$APP_DEPENDS_APK" \
    "$app_root" \
    "$apk_scripts" \
    "app" \
    "$output_dir/luci-app-nexroute_${RELEASE_VERSION}_all.apk" \
    "$MAINTAINER"

  build_apk_package \
    "$apk_bin" \
    "luci-i18n-nexroute-ru" \
    "$APK_INTERNAL_VERSION" \
    "$I18N_DESCRIPTION" \
    "libc luci-app-nexroute>=${RELEASE_VERSION}" \
    "$i18n_root" \
    "$apk_scripts" \
    "i18n" \
    "$output_dir/luci-i18n-nexroute-ru_${RELEASE_VERSION}_all.apk" \
    "$MAINTAINER"

  verify_ipk_metadata "$output_dir/nexroute_${RELEASE_VERSION}_all.ipk" "nexroute" "$RELEASE_VERSION"
  verify_ipk_metadata "$output_dir/luci-app-nexroute_${RELEASE_VERSION}_all.ipk" "luci-app-nexroute" "$RELEASE_VERSION"
  verify_ipk_metadata "$output_dir/luci-i18n-nexroute-ru_${RELEASE_VERSION}_all.ipk" "luci-i18n-nexroute-ru" "$RELEASE_VERSION"
  verify_apk_metadata "$apk_bin" "$output_dir/nexroute_${RELEASE_VERSION}_all.apk" "nexroute" "$APK_INTERNAL_VERSION"
  verify_apk_metadata "$apk_bin" "$output_dir/luci-app-nexroute_${RELEASE_VERSION}_all.apk" "luci-app-nexroute" "$APK_INTERNAL_VERSION"
  verify_apk_metadata "$apk_bin" "$output_dir/luci-i18n-nexroute-ru_${RELEASE_VERSION}_all.apk" "luci-i18n-nexroute-ru" "$APK_INTERNAL_VERSION"

  if [[ "${NEXROUTE_ALL_IN_ONE:-0}" == 1 ]]; then
    "$ROOT_DIR/tools/direct-dns/build-release.sh" "$RELEASE_VERSION" "$output_dir"
    "$ROOT_DIR/tools/direct-dns/test-select-helper.sh"
    local -a combined_arches=("")
    local arch
    if [[ -n "${NEXROUTE_ALL_IN_ONE_ARCH:-}" ]]; then
      read -r -a combined_arches <<< "$NEXROUTE_ALL_IN_ONE_ARCH"
      if (( ${#combined_arches[@]} == 0 )); then
        echo "No APK architectures specified" >&2
        return 1
      fi
    fi
    for arch in "${combined_arches[@]}"; do
      build_all_in_one_apk "$apk_bin" "$backend_root" "$app_root" "$i18n_root" "$apk_scripts" "$output_dir" "$arch"
    done
  fi
  if [[ "${NEXROUTE_BUILD_IPMATCH:-0}" == 1 ]]; then
    build_ipmatch_packages "$ipkg_build_bin" "$apk_bin" "$output_dir" "$apk_scripts"
  fi
  write_release_files "$output_dir"
  if [[ "${NEXROUTE_ALL_IN_ONE:-0}" == 1 ]]; then
    (cd "$output_dir" && cat DIRECT-DNS-SHA256SUMS >> SHA256SUMS && sha256sum DIRECT-DNS-SHA256SUMS >> SHA256SUMS && sha256sum -c SHA256SUMS)
  fi
  cleanup_work_dir
  print_summary "$output_dir"
}

main "$@"
