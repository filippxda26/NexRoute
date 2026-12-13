#!/bin/sh
# Check translation migration and automatic installation for Russian LuCI.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TEST_DIR=$(mktemp -d)
trap 'rm -rf "$TEST_DIR"' EXIT

# Load installer functions without invoking main.
sed '$d' "$ROOT/install.sh" > "$TEST_DIR/functions.sh"
# shellcheck source=/dev/null
. "$TEST_DIR/functions.sh"

WORK="$TEST_DIR/work"
LOG="$TEST_DIR/log"
mkdir -p "$WORK"
PM=apk

# The package-manager version comparison is not part of this test.
vercmp() {
	[ "$1" = "$2" ] && { echo 0; return; }
	echo -1
}

# Model LuCI's configured language independently of the test host.
uci() {
	printf '%s\n' "$LUCI_LANG"
}

reset_case() {
	LANG_OPT=''
	QUIET=0
	LUCI_LANG=en
	unset NEXROUTE_LUCI_LANG
	NEXROUTE_OLD=2.1.9
	APP_OLD=''
	I18N_OLD=''
	I18N=0
	F_VERSION=2.2.1
	NEXROUTE_COMPACT=0
	NEXROUTE_FILE=''
	FORK_URL=''
	NEED_NEXROUTE=0
	NEED_APP=0
	NEED_I18N=0
	RESULT_NEXROUTE=''
	F_CORE_MIN=''
}

assert_eq() {
	if [ "$1" != "$2" ]; then
		printf 'Expected <%s>, got <%s>\n' "$2" "$1" >&2
		exit 1
	fi
}

contains_line() {
	printf '%s\n' "$1" | grep -Fxq "$2"
}

# OpenWrt 25.12 reports the legacy virtual Provides in the installed package database.
printf '%s\n' \
	'nexroute	2.1.9	ca-bundle	luci-app-nexroute=2.1.9 luci-i18n-nexroute-ru=2.1.9' \
	> "$WORK/db"
reset_case
decide_nexroute >/dev/null
assert_eq "$I18N" 1
assert_eq "$NEED_NEXROUTE" 1
assert_eq "$NEED_APP" 1
assert_eq "$NEED_I18N" 1

# Even if the backend version is unchanged, split out a translation formerly provided by nexroute.
reset_case
NEXROUTE_OLD=2.2.1
F_VERSION=2.2.1
printf '%s\n' \
	'nexroute	2.2.1	ca-bundle	luci-app-nexroute=2.2.1 luci-i18n-nexroute-ru=2.2.1' \
	> "$WORK/db"
decide_nexroute >/dev/null
assert_eq "$I18N" 1
assert_eq "$NEED_NEXROUTE" 0
assert_eq "$NEED_APP" 1
assert_eq "$NEED_I18N" 1

# A user who had no Russian translation must not get one forced during an upgrade.
reset_case
printf '%s\n' 'nexroute	2.1.9	ca-bundle	' > "$WORK/db"
decide_nexroute >/dev/null
assert_eq "$I18N" 0
assert_eq "$NEED_I18N" 0

# The configured language takes priority over installer output and the page hint.
for lang in ru ru_RU ru-RU; do
	reset_case
	LUCI_LANG=$lang
	LANG_OPT=en
	NEXROUTE_LUCI_LANG=en
	decide_nexroute >/dev/null
	assert_eq "$I18N" 1
	assert_eq "$NEED_I18N" 1
done

reset_case
LUCI_LANG=en
LANG_OPT=ru
NEXROUTE_LUCI_LANG=ru
decide_nexroute >/dev/null
assert_eq "$I18N" 0
assert_eq "$NEED_I18N" 0

# Auto follows the effective LuCI language, not the installer messages.
reset_case
LUCI_LANG=auto
LANG_OPT=en
NEXROUTE_LUCI_LANG=ru
NEXROUTE_OLD=$F_VERSION
APP_OLD=$F_VERSION
decide_nexroute >/dev/null
assert_eq "$NEED_NEXROUTE" 0
assert_eq "$NEED_APP" 0
assert_eq "$NEED_I18N" 1

reset_case
LUCI_LANG=auto
LANG_OPT=ru
NEXROUTE_LUCI_LANG=en
decide_nexroute >/dev/null
assert_eq "$I18N" 0
assert_eq "$NEED_I18N" 0

# The old web runner has no separate language hint; keep upgrades working.
for lang in ru en; do
	reset_case
	LUCI_LANG=auto
	QUIET=1
	LANG_OPT=$lang
	decide_nexroute >/dev/null
	case "$lang" in ru) assert_eq "$NEED_I18N" 1 ;; en) assert_eq "$NEED_I18N" 0 ;; esac
done

# SSH has no browser; --lang only changes output in ordinary CLI runs.
reset_case
LUCI_LANG=auto
LANG_OPT=ru
decide_nexroute >/dev/null
assert_eq "$NEED_I18N" 0

# An existing translation is retained even when LuCI is English.
# A separately installed translation remains recognized as before.
reset_case
I18N_OLD=2.1.9
printf '%s\n' \
	'nexroute	2.1.9	ca-bundle	' \
	'luci-i18n-nexroute-ru	2.1.9	luci-base	' \
	> "$WORK/db"
decide_nexroute >/dev/null
assert_eq "$I18N" 1
assert_eq "$NEED_I18N" 1

# The separate translation file is included in the world entries unpinned for the APK transaction.
FILE_NEXROUTE=/tmp/nexroute.apk
FILE_APP=/tmp/luci-app-nexroute.apk
FILE_I18N=/tmp/luci-i18n-nexroute-ru.apk
FILE_CORE=/tmp/sing-box-NexRoute.apk
FILE_IP=''
REMOVE_PKGS=sing-box-forkop
FOREIGN_WORLD=''
targets=$(apk_world_targets)
for name in nexroute luci-app-nexroute luci-i18n-nexroute-ru sing-box-NexRoute; do
	contains_line "$targets" "$name" || {
		printf 'Missing %s from APK world migration targets\n' "$name" >&2
		exit 1
	}
done

# A compact APK is chosen by exact architecture and the release checksum list.
PM=apk EXT=apk ARCH=x86_64
reset_case
printf '%064d  %s\n' 0 "nexroute_${F_VERSION}_x86_64.apk" > "$WORK/nexroute.sums"
select_nexroute_package
assert_eq "$NEXROUTE_COMPACT" 1
assert_eq "$NEXROUTE_FILE" "nexroute_${F_VERSION}_x86_64.apk"
# Existing split packages at the same version must migrate to the compact APK.
NEXROUTE_OLD=$F_VERSION
APP_OLD=$F_VERSION
I18N_OLD=$F_VERSION
printf 'nexroute\t%s\tca-bundle\t\n' "$F_VERSION" > "$WORK/db"
decide_nexroute >/dev/null
assert_eq "$NEED_NEXROUTE$NEED_APP$NEED_I18N" 100
assert_eq "$I18N" 1
FILE_NEXROUTE=/tmp/nexroute.apk FILE_APP='' FILE_I18N='' FILE_CORE=''
targets=$(apk_world_targets)
for name in nexroute luci-app-nexroute luci-i18n-nexroute-ru nexroute-direct-dns-ipmatch; do
	contains_line "$targets" "$name"
done

# Model a complete compact installation without relying on real router binaries.
COMPACT_HELPERS_OK=1
compact_ready() { [ "$COMPACT_HELPERS_OK" = 1 ] && compact_installed; }
reset_case
ARCH=aarch64_cortex-a53
printf '%064d  %s\n' 0 "nexroute_${F_VERSION}_aarch64_cortex-a53.apk" > "$WORK/nexroute.sums"
select_nexroute_package
assert_eq "$NEXROUTE_FILE" "nexroute_${F_VERSION}_aarch64_cortex-a53.apk"
NEXROUTE_OLD=$F_VERSION
printf 'nexroute\t%s\tca-bundle\tluci-app-nexroute=%s luci-i18n-nexroute-ru=%s nexroute-direct-dns-ipmatch=%s\n' "$F_VERSION" "$F_VERSION" "$F_VERSION" "$F_VERSION" > "$WORK/db"
decide_nexroute >/dev/null
assert_eq "$NEED_NEXROUTE$NEED_APP$NEED_I18N" 000

# Same-version compact repair when a helper is missing.
COMPACT_HELPERS_OK=0
decide_nexroute >/dev/null
assert_eq "$NEED_NEXROUTE$NEED_APP$NEED_I18N" 100
COMPACT_HELPERS_OK=1
NEED_NEXROUTE=0

# Upgrading compact packages never downloads separate LuCI or translation APKs.
F_VERSION=2.2.2
printf '%064d  %s\n' 0 "nexroute_${F_VERSION}_aarch64_cortex-a53.apk" > "$WORK/nexroute.sums"
select_nexroute_package
decide_nexroute >/dev/null
assert_eq "$NEED_NEXROUTE$NEED_APP$NEED_I18N" 100

# No matching compact asset: split installations can still use the universal APK.
reset_case
ARCH=mips_24kc
select_nexroute_package
assert_eq "$NEXROUTE_COMPACT" 0
assert_eq "$NEXROUTE_FILE" "nexroute_${F_VERSION}_all.apk"
printf 'nexroute\t%s\tca-bundle\t\n' "$NEXROUTE_OLD" > "$WORK/db"
decide_nexroute >/dev/null
assert_eq "$NEED_NEXROUTE$NEED_APP$NEED_I18N" 110

# Never silently remove DNS support when an installed compact package has no successor.
printf 'nexroute\t%s\tca-bundle\tnexroute-direct-dns-ipmatch=%s\n' "$NEXROUTE_OLD" "$NEXROUTE_OLD" > "$WORK/db"
if (fail() { exit 1; }; decide_nexroute >/dev/null); then
	printf '%s\n' 'Unexpected downgrade to split APK' >&2
	exit 1
fi

# Older bundled relay installations must also keep their helper.
printf 'nexroute\t%s\tca-bundle\tluci-app-nexroute=%s\n' "$NEXROUTE_OLD" "$NEXROUTE_OLD" > "$WORK/db"
legacy_bundled_dns_installed() { [ "$PM" = apk ] && pkg_provides nexroute luci-app-nexroute; }
if (fail() { exit 1; }; decide_nexroute >/dev/null); then
	printf '%s\n' 'Unexpected loss of legacy DNS relay' >&2
	exit 1
fi

PM=opkg EXT=ipk
select_nexroute_package
assert_eq "$NEXROUTE_COMPACT" 0
assert_eq "$NEXROUTE_FILE" "nexroute_${F_VERSION}_all.ipk"

printf '%s\n' 'Installer translation and architecture selection tests passed'
