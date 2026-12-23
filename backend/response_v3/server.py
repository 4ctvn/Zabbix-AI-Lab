#!/usr/bin/env python3
"""Localhost-only authenticated HTTP responder + CLI for Zabbix 7.0.32 Actions & Manual Event Actions."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import json
import os
from pathlib import Path
import secrets
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from response_v3 import config, ledger
from response_v3.engine import ResponseEngine


def ensure_token(path: Path | None = None) -> str:
    p = Path(path) if path else config.TOKEN_FILE
    p.parent.mkdir(parents=True, exist_ok=True)
    if p.is_file():
        tok = p.read_text(encoding="utf-8").strip()
        if len(tok) >= 32:
            return tok
    tok = secrets.token_hex(32)
    fd = os.open(p, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(tok + "\n")
    return tok


class ResponderHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print(f"[zbx-resp-v3] {self.address_string()} - {fmt % args}", flush=True)

    def _send(self, code: int, body: dict):
        raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/health":
            return self._send(200, {"status": "ok"})
        return self._send(404, {"error": "not_found"})

    def do_POST(self):
        token = self.headers.get("X-Zbx-Resp-Token", "")
        if not hmac.compare_digest(token, self.server.expected_token):
            return self._send(403, {"ok": False, "message": "Unauthorized responder token"})
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 8192:
            return self._send(400, {"ok": False, "message": "Invalid payload size"})
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            return self._send(400, {"ok": False, "message": "Invalid JSON"})

        eng: ResponseEngine = self.server.engine
        event_id = str(payload.get("event_id", "")).strip()
        actor = str(payload.get("actor", "")).strip()

        if self.path == "/api/l2-auto":
            res = eng.run_level2(event_id, actor="zabbix-action-auto")
            return self._send(200, res)
        if self.path == "/api/l3-manual":
            expected = payload.get("expected_scenario") or None
            res = eng.run_level3(event_id, actor=actor, expected_scenario=expected)
            return self._send(200, res)
        if self.path == "/api/history":
            res = eng.history_text(event_id)
            return self._send(200, res)
        if self.path == "/api/undo":
            action_id = str(payload.get("action_id", "")).strip()
            res = eng.undo_action(event_id, action_id, actor=actor)
            return self._send(200, res)
        if self.path == "/api/host-history":
            host_name = str(payload.get("host_name", "")).strip()
            res = eng.host_history_text(host_name)
            return self._send(200, res)
        if self.path == "/api/host-undo":
            host_name = str(payload.get("host_name", "")).strip()
            action_id = str(payload.get("action_id", "")).strip()
            res = eng.undo_action_for_host(host_name, action_id, actor=actor)
            return self._send(200, res)
        return self._send(404, {"ok": False, "message": "Unknown endpoint"})


def serve():
    raise RuntimeError("Public edition does not start a responder")


    raise RuntimeError("Public edition does not start a responder")
if __name__ == "__main__":
    raise SystemExit("Reference only. See docs/CONFIGURATION.md")
