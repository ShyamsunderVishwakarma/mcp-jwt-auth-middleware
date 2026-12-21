"""Local development token issuer (NOT for production).

    python scripts/dev_issuer.py serve --port 9000      # JWKS at http://127.0.0.1:9000/.well-known/jwks.json
    python scripts/dev_issuer.py mint --sub agent-1 --scope "tools:read tools:execute" --ttl 300

Keys are generated on first use in ``.dev-keys/`` (git-ignored). The issuer URL defaults
to http://127.0.0.1:9000 and the audience to http://127.0.0.1:8765, matching
examples/config.example.toml.
"""

from __future__ import annotations

import argparse
import json
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

KEY_DIR = Path(__file__).resolve().parents[1] / ".dev-keys"
DEFAULT_ISS = "http://127.0.0.1:9000"
DEFAULT_AUD = "http://127.0.0.1:8765"


def load_or_create_key(key_dir: Path = KEY_DIR):
    key_dir.mkdir(exist_ok=True)
    pem = key_dir / "private.pem"
    if not pem.exists():
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
        pem.chmod(0o600)
        (key_dir / "kid").write_text(uuid.uuid4().hex[:12])
        (key_dir / "public.pem").write_bytes(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    key = serialization.load_pem_private_key(pem.read_bytes(), password=None)
    return key, (key_dir / "kid").read_text().strip()


def jwks(key, kid: str) -> dict:
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update(kid=kid, use="sig", alg="RS256")
    return {"keys": [jwk]}


def mint(key, kid: str, sub: str, scope: str, ttl: int, iss: str = DEFAULT_ISS, aud: str = DEFAULT_AUD,
         client_id: str = "dev-client", extra: dict | None = None) -> str:
    now = int(time.time())
    claims = {"iss": iss, "aud": aud, "sub": sub, "client_id": client_id, "scope": scope,
              "iat": now, "nbf": now, "exp": now + ttl, "jti": uuid.uuid4().hex}
    claims.update(extra or {})
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": kid, "typ": "at+jwt"})


def serve(port: int) -> None:
    key, kid = load_or_create_key()
    body = json.dumps(jwks(key, kid)).encode()

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/.well-known/jwks.json":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, *a):
            pass

    print(f"dev issuer: JWKS at http://127.0.0.1:{port}/.well-known/jwks.json (kid={kid})")
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()


def main() -> None:
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--port", type=int, default=9000)
    m = sub.add_parser("mint")
    m.add_argument("--sub", default="agent-1")
    m.add_argument("--scope", default="tools:read tools:execute resources:read")
    m.add_argument("--ttl", type=int, default=300)
    m.add_argument("--iss", default=DEFAULT_ISS)
    m.add_argument("--aud", default=DEFAULT_AUD)
    a = p.parse_args()
    if a.cmd == "serve":
        serve(a.port)
    else:
        key, kid = load_or_create_key()
        print(mint(key, kid, a.sub, a.scope, a.ttl, a.iss, a.aud))


if __name__ == "__main__":
    main()
