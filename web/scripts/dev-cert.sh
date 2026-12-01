#!/usr/bin/env bash
# Self-signed dev certificate for localhost; the agent trusts it through caFile.
set -euo pipefail
D="$(cd "$(dirname "$0")/.." && pwd)/certs"
mkdir -p "$D"
[ -f "$D/cert.pem" ] && { echo "exists: $D/cert.pem"; exit 0; }
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -keyout "$D/key.pem" -out "$D/cert.pem" 2>/dev/null
chmod 600 "$D/key.pem"
echo "created $D/cert.pem"
