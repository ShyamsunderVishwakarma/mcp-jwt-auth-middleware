import json
import time
import uuid

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from mcp_jwt_auth import AuthConfig, AuthMiddleware, TokenValidator
from mcp_jwt_auth.app import NotesApp
from mcp_jwt_auth.jwks import JWKSKeyResolver

ISS = "https://auth.example.com"
AUD = "https://mcp.example.com"


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def _rsa():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def keys():
    return {"k1": _rsa(), "k2": _rsa(), "attacker": _rsa()}


def jwk_of(key, kid):
    d = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    d.update(kid=kid, use="sig", alg="RS256")
    return d


class FakeJWKS:
    """In-memory JWKS endpoint whose key set can be rotated by tests."""

    def __init__(self, keys: dict):
        self.published = {"k1": keys["k1"]}
        self.calls = 0

    def __call__(self, url):
        self.calls += 1
        return {"keys": [jwk_of(k, kid) for kid, k in self.published.items()]}


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def jwks_endpoint(keys):
    return FakeJWKS(keys)


@pytest.fixture
def config():
    return AuthConfig(issuer=ISS, audience=[AUD], algorithms=["RS256"],
                      jwks_url="https://auth.example.com/.well-known/jwks.json",
                      resource_url=AUD, tool_scopes={"add_note": ["notes:write"], "delete_note": ["notes:admin"]})


@pytest.fixture
def validator(config, jwks_endpoint, clock):
    resolver = JWKSKeyResolver(config.jwks_url, cache_seconds=300, min_refresh_seconds=10,
                               fetch=jwks_endpoint, clock=clock)
    return TokenValidator(config, key_resolver=resolver, clock=clock)


@pytest.fixture
def middleware(config, validator):
    return AuthMiddleware(NotesApp(), config, validator=validator)


@pytest.fixture
def make_token(keys, clock):
    def make(scope="tools:read tools:execute resources:read", *, kid="k1", key=None, alg="RS256",
             exp_in=300, nbf_in=0, drop=(), headers=None, **claims):
        now = int(clock.t)
        payload = {"iss": ISS, "aud": AUD, "sub": "agent-1", "client_id": "client-a", "scope": scope,
                   "iat": now, "nbf": now + nbf_in, "exp": now + exp_in, "jti": uuid.uuid4().hex}
        payload.update(claims)
        for c in drop:
            payload.pop(c, None)
        h = {"kid": kid, **(headers or {})}
        signing_key = key if key is not None else keys[kid]
        return jwt.encode(payload, signing_key, algorithm=alg, headers=h)
    return make


def rpc(method, params=None, rid=1):
    m = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        m["params"] = params
    return json.dumps(m).encode()


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


def public_pem(key):
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo).decode()
