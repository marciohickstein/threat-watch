#!/usr/bin/env bash
# packaging/update.sh against a local "release" (file://), with dpkg-query and apt-get stubbed: no root needed.
# usage: tests/update/run.sh
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
UPDATE="$HERE/../../packaging/update.sh"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
fail() { echo "FAIL: $*"; exit 1; }

# Stubs: the "installed" version comes from $W/installed; apt-get only records its arguments.
mkdir -p "$W/bin" "$W/rel"
printf '#!/bin/sh\ncat "%s/installed"\n' "$W" > "$W/bin/dpkg-query"
printf '#!/bin/sh\necho "$@" > "%s/apt-called"\n' "$W" > "$W/bin/apt-get"
chmod +x "$W/bin/"*

deb() {  # deb <version>: builds a minimal ssh-monitor-agent package as the release asset
    local d="$W/pkg"
    rm -rf "$d" && mkdir -p "$d/DEBIAN"
    printf 'Package: ssh-monitor-agent\nVersion: %s\nArchitecture: amd64\nMaintainer: t <t@t>\nDescription: t\n' "$1" > "$d/DEBIAN/control"
    dpkg-deb --root-owner-group --build "$d" "$W/rel/ssh-monitor-agent_amd64.deb" >/dev/null
}
run() { rm -f "$W/apt-called"; PATH="$W/bin:$PATH" SSHMON_UPDATE_BASE="file://$W/rel" bash "$UPDATE" > "$W/out" 2>&1; }

echo 0.3.0 > "$W/installed"

# Same version: nothing installed.
echo 0.3.0 > "$W/rel/VERSION"; deb 0.3.0
run || fail "up-to-date run failed: $(cat "$W/out")"
[[ ! -e $W/apt-called ]] || fail "installed although up to date"

# Older release (e.g. a rollback tag): never downgrades.
echo 0.2.9 > "$W/rel/VERSION"; deb 0.2.9
run || fail "older-release run failed"
[[ ! -e $W/apt-called ]] || fail "downgraded"

# Newer release: installs the downloaded package, keeping local config.
echo 0.3.1 > "$W/rel/VERSION"; deb 0.3.1
run || fail "update run failed: $(cat "$W/out")"
grep -q -- '--force-confold .*/agent.deb' "$W/apt-called" || fail "apt-get not called as expected: $(cat "$W/apt-called" 2>/dev/null)"

# Package version differs from VERSION: refuses.
echo 0.3.2 > "$W/rel/VERSION"; deb 0.3.1
! run || fail "accepted a mismatched package"
[[ ! -e $W/apt-called ]] || fail "installed a mismatched package"

# Garbage VERSION: refuses.
echo '<html>' > "$W/rel/VERSION"
! run || fail "accepted a malformed VERSION"

echo "update.sh: all checks passed"
