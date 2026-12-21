"""HTTP server for the MCP endpoint (JSON responses over POST, as in Streamable HTTP).

Routes
------
POST /mcp                                    JSON-RPC, protected by AuthMiddleware
GET  /.well-known/oauth-protected-resource   RFC 9728 metadata (public)
GET  /healthz                                liveness (public)
"""

from __future__ import annotations

import argparse
import json
import logging
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Optional

from .app import NotesApp
from .config import AuthConfig
from .middleware import AuthMiddleware

log = logging.getLogger("mcp_jwt_auth.server")
MAX_BODY = 1 << 20  # 1 MiB


def protected_resource_metadata(cfg: AuthConfig) -> dict:
    scopes = sorted({s for v in cfg.method_scopes.values() for s in (v or [])} |
                    {s for v in cfg.tool_scopes.values() for s in v})
    return {"resource": cfg.resource_url or "", "authorization_servers": [cfg.issuer],
            "scopes_supported": scopes, "bearer_methods_supported": ["header"],
            "resource_signing_alg_values_supported": cfg.algorithms}


def make_handler(middleware: AuthMiddleware):
    class Handler(BaseHTTPRequestHandler):
        server_version = "mcp-jwt-auth/0.1"

        def log_message(self, fmt, *args):  # route access log through logging
            log.debug("%s - %s", self.address_string(), fmt % args)

        def _send(self, status: int, body: Optional[bytes], headers: Optional[dict] = None,
                  ctype: str = "application/json"):
            self.send_response(status)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            if body:
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
            else:
                self.send_header("Content-Length", "0")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_GET(self):
            if self.path == "/.well-known/oauth-protected-resource":
                return self._send(200, json.dumps(protected_resource_metadata(middleware.config)).encode())
            if self.path == "/healthz":
                return self._send(200, b'{"status":"ok"}')
            self._send(404, b'{"error":"not found"}')

        def do_POST(self):
            if self.path != "/mcp":
                return self._send(404, b'{"error":"not found"}')
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                return self._send(413, b'{"error":"request too large"}')
            body = self.rfile.read(length)
            result = middleware.process(dict(self.headers.items()), body)
            self._send(result.status, result.encode(), result.headers)

    return Handler


def build_server(host: str, port: int, config: AuthConfig, app=None) -> ThreadingHTTPServer:
    middleware = AuthMiddleware(app or NotesApp(), config)
    return ThreadingHTTPServer((host, port), make_handler(middleware))


def main() -> None:
    p = argparse.ArgumentParser(description="JWT-protected MCP server")
    p.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8765)))
    p.add_argument("--config", help="TOML config file (overrides MCP_AUTH_CONFIG)")
    a = p.parse_args()
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    cfg = AuthConfig.load(path=a.config)
    if not cfg.resource_url:
        cfg.resource_url = f"http://{a.host}:{a.port}"
    srv = build_server(a.host, a.port, cfg)
    log.info("MCP endpoint http://%s:%d/mcp  issuer=%s audience=%s algorithms=%s", a.host, a.port,
             cfg.issuer, cfg.audience, cfg.algorithms)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
