#!/bin/sh
# Check migration from the old all-in-one NexRoute package to separate LuCI packages.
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

reset_case() {
	NEXROUTE_OLD=2.1.9
	APP_OLD=''
	I18N_OLD=''
	I18N=0
	F_VERSION=2.2.1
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

printf '%s\n' 'Installer virtual-translation migration tests passed'
