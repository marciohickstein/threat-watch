#!/bin/bash
# Installs the latest ssh-monitor-agent release when it is newer than the installed one.
# Run by ssh-monitor-agent-update.timer (as root). Safe to run by hand: exits quietly when up to date.
set -euo pipefail

# shortcut: no GPG signature, trust comes from HTTPS to GitHub; switch to a signed APT repo when the fleet
# grows or machines belong to outside clients.
BASE="${SSHMON_UPDATE_BASE:-https://github.com/marciohickstein/threat-watch/releases/latest/download}"

# The whole body lives in main: apt replaces this very file while it runs, and bash reads scripts lazily.
main() {
    local latest installed tmp
    latest=$(curl -fsSL --max-time 30 "$BASE/VERSION" | tr -d '[:space:]')
    if [[ ! $latest =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo "unexpected VERSION from $BASE: '$latest'" >&2
        return 1
    fi
    installed=$(dpkg-query -W -f='${Version}' ssh-monitor-agent)
    if ! dpkg --compare-versions "$latest" gt "$installed"; then
        echo "up to date ($installed)"
        return 0
    fi

    tmp=$(mktemp -d)
    # shellcheck disable=SC2064  # expand now: the EXIT trap runs after main, when $tmp is out of scope
    trap "rm -rf '$tmp'" EXIT
    curl -fsSL --max-time 300 -o "$tmp/agent.deb" "$BASE/ssh-monitor-agent_amd64.deb"
    if [[ $(dpkg-deb -f "$tmp/agent.deb" Package) != ssh-monitor-agent || $(dpkg-deb -f "$tmp/agent.deb" Version) != "$latest" ]]; then
        echo "downloaded package does not match ssh-monitor-agent $latest" >&2
        return 1
    fi
    echo "updating $installed -> $latest"
    # confold keeps a locally edited agent.json; postinst restarts the running agent.
    DEBIAN_FRONTEND=noninteractive apt-get install -y -o DPkg::Lock::Timeout=600 \
        -o Dpkg::Options::=--force-confold "$tmp/agent.deb"
}

main "$@"
exit
