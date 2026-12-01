#!/usr/bin/env python3
"""Test-only HTTPS mock of the central API (not a backend).

usage: mock_api.py PORT CERT KEY STATE_JSON
Dedups by eventId like the real API must; writes counters to STATE_JSON after each request.
"""
import json
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

if len(sys.argv) != 5:
    sys.exit("usage: mock_api.py PORT CERT KEY STATE_JSON  (see agent/README.md)")
PORT, CERT, KEY, STATE = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
INSTALL_TOKEN, CREDENTIAL = "install-token-123", "agent-secret-xyz"
state = {"events": {}, "received": 0, "heartbeats": 0, "registered": 0}
try:  # survive restarts like the real API's database (needed to check central dedup)
    with open(STATE) as f:
        saved = json.load(f)
    state.update({k: saved[k] for k in ("received", "heartbeats", "registered")})
    state["events"] = {i: {"eventType": t} for i, t in saved["ids"].items()}
except (OSError, ValueError, KeyError):
    pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def handle(self):
        try:
            super().handle()
        except (ConnectionError, ssl.SSLError):
            pass  # probes and rejected TLS handshakes

    def reply(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        with open(STATE, "w") as f:
            json.dump({k: (len(v) if k == "events" else v) for k, v in state.items()}
                      | {"ids": {i: e["eventType"] for i, e in state["events"].items()}}, f)

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        if self.path == "/api/v1/agents/register":
            if token != INSTALL_TOKEN:
                return self.reply(401, {"error": "bad token"})
            state["registered"] += 1
            return self.reply(201, {"agentId": "agent-1", "credential": CREDENTIAL})
        if token != CREDENTIAL:
            return self.reply(401, {"error": "revoked"})
        if self.path == "/api/v1/agents/heartbeat":
            spec = {"version", "uptime", "pendingEvents", "lastSend", "lastEvent", "errors", "collectorStatus"}
            if not spec <= data.keys():
                return self.reply(400, {"error": "missing " + ",".join(sorted(spec - data.keys()))})
            state["heartbeats"] += 1
            return self.reply(200, {})
        if self.path == "/api/v1/events/batch":
            accepted, rejected = [], []
            for e in data.get("events", []):
                state["received"] += 1
                if e.get("schemaVersion") != 1 or e.get("username") == "reject-me":  # per-event rejection
                    rejected.append({"eventId": e.get("eventId"), "reason": "invalid_field"})
                    continue
                if e["eventId"] not in state["events"]:  # dedup by eventId
                    with open(STATE.removesuffix(".json") + ".events.jsonl", "a") as f:
                        f.write(json.dumps(e) + "\n")
                state["events"][e["eventId"]] = e
                accepted.append(e["eventId"])
            return self.reply(200, {"acceptedIds": accepted, "rejectedIds": rejected})
        self.reply(404, {})


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(CERT, KEY)
srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
