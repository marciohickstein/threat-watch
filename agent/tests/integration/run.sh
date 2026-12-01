#!/usr/bin/env bash
# End-to-end test against the mock API, no root needed (file source on a temp log).
# Covers: register via stdin, TLS verification (bad CA rejected), delivery, API outage +
# agent restart without central duplicates (AC03), revoked credential, no secrets in logs (AC05).
# usage: tests/integration/run.sh path/to/ssh-monitor-agent
set -euo pipefail
BIN=$(realpath "$1")
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d)
PORT=$((20000 + RANDOM % 20000))
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$W"' EXIT
fail() { echo "FAIL: $*"; echo "--- agent log"; cat "$W"/agent*.log 2>/dev/null || true; exit 1; }
jget() { python3 -c "import json,sys; print(json.load(open('$W/state.json'))['$1'])" 2>/dev/null; }
wait_for() { for _ in $(seq 1 100); do eval "$1" && return 0; sleep 0.2; done; fail "timeout: $1"; }

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost \
  -keyout "$W/key.pem" -out "$W/cert.pem" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=other -keyout "$W/k2.pem" -out "$W/other.pem" 2>/dev/null

touch "$W/auth.log"
cat > "$W/agent.json" <<EOF
{"apiUrl": "https://localhost:$PORT", "caFile": "$W/cert.pem", "source": "file", "logFiles": ["$W/auth.log"],
 "dbPath": "$W/events.db", "credentialPath": "$W/credential.json", "sendIntervalSec": 1, "heartbeatIntervalSec": 10, "logLevel": "debug"}
EOF
sed "s|$W/cert.pem|$W/other.pem|" "$W/agent.json" > "$W/badca.json"
start_api() { python3 "$HERE/mock_api.py" "$PORT" "$W/cert.pem" "$W/key.pem" "$W/state.json" & API=$!; wait_for "curl -sk -o /dev/null https://localhost:$PORT/"; }
start_agent() { "$BIN" run --config "$W/agent.json" >>"$W/agent.log" 2>&1 & AGENT=$!; sleep 0.5; }
add_lines() { for i in $(seq "$1" "$2"); do
  echo "2026-11-29T00:10:23.000000-03:00 h sshd-session[1]: Failed password for invalid user u$i from 2001:db8::$i port 22 ssh2" >> "$W/auth.log"; done; }

"$BIN" validate-config --config "$W/agent.json" >/dev/null || fail "validate-config"
"$BIN" run --config "$W/agent.json" 2>/dev/null && fail "run must refuse without registration"
start_api
echo install-token-123 | "$BIN" register --config "$W/badca.json" 2>"$W/agent-badca.log" && fail "untrusted CA accepted"
echo wrong | "$BIN" register --config "$W/agent.json" 2>/dev/null && fail "bad token accepted"
echo install-token-123 | "$BIN" register --config "$W/agent.json" >/dev/null || fail "register"
[ "$(stat -c %a "$W/credential.json")" = 600 ] || fail "credential mode"

start_agent
add_lines 1 50
wait_for '[ "$(jget events)" = 50 ]'
wait_for '[ "$(jget heartbeats)" -ge 1 ]'

# AC03: API down, events queue locally, agent restarts, API comes back.
kill $API; wait $API 2>/dev/null || true
add_lines 51 80
sleep 2
kill -TERM $AGENT; wait $AGENT || fail "agent did not exit cleanly on SIGTERM"
start_agent
add_lines 81 100
start_api
wait_for '[ "$(jget events)" = 100 ]'
sleep 2
[ "$(jget events)" = 100 ] || fail "expected exactly 100 unique events"

"$BIN" status --config "$W/agent.json" | grep -q "queue: 0 pending" || fail "queue not drained"

# Per-event rejection (spec rejectedIds:[{eventId,reason}]): isolated, not resent forever.
echo "2026-11-29T00:11:00.000000-03:00 h sshd-session[1]: Failed password for invalid user reject-me from 203.0.113.9 port 22 ssh2" >> "$W/auth.log"
add_lines 106 107
wait_for '[ "$(jget events)" = 102 ]'
wait_for '"$BIN" status --config "$W/agent.json" | grep -q "rejected (isolated): 1"'
"$BIN" status --config "$W/agent.json" | grep -q "queue: 0 pending" || fail "rejected event left in queue"
kill -TERM $AGENT; wait $AGENT || true

# AC05: revoked credential stops delivery and keeps the queue.
sed -i 's/agent-secret-xyz/revoked-secret/' "$W/credential.json"
add_lines 101 105
start_agent
wait_for 'grep -q "rejected the agent credential" "$W/agent.log"'
kill -TERM $AGENT; wait $AGENT || true
"$BIN" status --config "$W/agent.json" | grep -q "queue: 5 pending" || fail "queue must be kept on 401"
grep -q -e agent-secret-xyz -e install-token-123 "$W"/agent*.log && fail "secret leaked into logs"
echo "integration OK (received $(jget received) deliveries for $(jget events) unique events)"
