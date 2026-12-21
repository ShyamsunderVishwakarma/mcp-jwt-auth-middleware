"""End-to-end demo: dev issuer (JWKS) + protected MCP server + agent requests.

    python examples/demo.py

Starts both servers in-process on free ports, then sends a series of agent requests with
different tokens and prints the HTTP status, WWW-Authenticate header and JSON-RPC result.
"""

from __future__ import annotations

import json
import logging
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import jwt

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]

from dev_issuer import jwks, load_or_create_key, mint  # noqa: E402
from mcp_jwt_auth import AuthConfig  # noqa: E402
from mcp_jwt_auth.server import build_server  # noqa: E402


def start(server):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


def post(url, msg, token=None):
    req = urllib.request.Request(url, data=json.dumps(msg).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Accept": "application/json"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, dict(r.headers), json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), json.loads(e.read() or b"null")


def main():
    logging.basicConfig(level=logging.INFO, format="   audit: %(message)s")
    logging.getLogger("mcp_jwt_auth.jwks").setLevel(logging.WARNING)
    key, kid = load_or_create_key(Path(tempfile.mkdtemp()) / "keys")
    jwks_body = json.dumps(jwks(key, kid)).encode()

    class Jwks(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(jwks_body)

        def log_message(self, *a):
            pass

    iss_port = start(ThreadingHTTPServer(("127.0.0.1", 0), Jwks))
    iss = f"http://127.0.0.1:{iss_port}"
    cfg = AuthConfig.load(env={}, path=ROOT / "examples" / "config.example.toml",
                          issuer=iss, jwks_url=f"{iss}/.well-known/jwks.json")
    srv = build_server("127.0.0.1", 0, cfg)
    port = srv.server_address[1]
    cfg.resource_url = aud = f"http://127.0.0.1:{port}"
    cfg.audience = [aud]
    start(srv)
    url = f"{aud}/mcp"

    def tok(scope, ttl=300, **kw):
        return mint(key, kid, kw.pop("sub", "agent-7"), scope, ttl, iss, kw.pop("aud", aud), extra=kw or None)

    reader = tok("tools:read tools:execute resources:read")
    writer = tok("tools:read tools:execute resources:read resources:write notes:write")
    other_key_token = jwt.encode({"iss": iss, "aud": aud, "sub": "x", "iat": int(time.time()),
                                  "exp": int(time.time()) + 60}, "not-the-issuer-key-but-32-bytes-long!!",
                                 algorithm="HS256")
    cases = [
        ("no token", {"method": "tools/list"}, None),
        ("malformed token", {"method": "tools/list"}, "abc.def"),
        ("expired token", {"method": "tools/list"}, tok("tools:read", ttl=-120)),
        ("wrong audience", {"method": "tools/list"}, tok("tools:read", aud="https://other-server")),
        ("HS256 forgery (alg not allowed)", {"method": "tools/list"}, other_key_token),
        ("reader: initialize", {"method": "initialize", "params": {"protocolVersion": "2025-06-18"}}, reader),
        ("reader: tools/list", {"method": "tools/list"}, reader),
        ("reader: search_notes", {"method": "tools/call", "params": {"name": "search_notes",
                                                                     "arguments": {"query": "welcome"}}}, reader),
        ("reader: add_note (needs notes:write)", {"method": "tools/call", "params": {"name": "add_note",
                                                                                     "arguments": {"text": "hi"}}}, reader),
        ("reader: resources/write", {"method": "resources/write", "params": {"uri": "note://1", "text": "x"}}, reader),
        ("writer: add_note", {"method": "tools/call", "params": {"name": "add_note",
                                                                 "arguments": {"text": "hello from writer"}}}, writer),
        ("writer: delete_note (needs notes:admin)", {"method": "tools/call",
                                                     "params": {"name": "delete_note", "arguments": {"id": 1}}}, writer),
        ("writer: resources/read", {"method": "resources/read", "params": {"uri": "note://2"}}, writer),
        ("unknown method", {"method": "admin/shutdown"}, writer),
    ]
    for i, (title, msg, token) in enumerate(cases, 1):
        print(f"\n[{i:>2}] {title}")
        status, headers, body = post(url, {"jsonrpc": "2.0", "id": i, **msg}, token)
        print(f"     HTTP {status}")
        if "WWW-Authenticate" in headers:
            print(f"     WWW-Authenticate: {headers['WWW-Authenticate'][:150]}")
        out = body.get("error") if body and "error" in body else (body or {}).get("result")
        print(f"     {'error' if body and 'error' in body else 'result'}: {json.dumps(out)[:160]}")
    with urllib.request.urlopen(f"{aud}/.well-known/oauth-protected-resource") as r:
        print("\nProtected resource metadata:", r.read().decode())
    srv.shutdown()


if __name__ == "__main__":
    main()
