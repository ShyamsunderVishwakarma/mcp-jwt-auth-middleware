"""Authentication configuration from environment variables and/or a TOML file.

Precedence: explicit keyword args > environment variables > TOML file > defaults.

Environment variables
---------------------
MCP_AUTH_ISSUER            expected ``iss`` claim (required)
MCP_AUTH_AUDIENCE          expected ``aud`` claim; comma-separated for several (required)
MCP_AUTH_ALGORITHMS        allowed algorithms, comma-separated (default: RS256)
MCP_AUTH_JWKS_URL          JWKS endpoint for asymmetric keys
MCP_AUTH_PUBLIC_KEY_FILE   PEM public key (alternative to JWKS)
MCP_AUTH_SHARED_SECRET     pre-shared secret for HS256/384/512
MCP_AUTH_LEEWAY_SECONDS    clock-skew tolerance for exp/nbf/iat (default: 30)
MCP_AUTH_JWKS_CACHE_SECONDS  how long fetched keys are trusted (default: 300)
MCP_AUTH_RESOURCE_URL      this server's canonical URL (for RFC 9728 metadata)
MCP_AUTH_CONFIG            path to a TOML file with the same keys (lower-case, no prefix)
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping, Optional

ASYMMETRIC = {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}
SYMMETRIC = {"HS256", "HS384", "HS512"}

# Default scope requirements per MCP method. ``None`` = any authenticated caller.
DEFAULT_METHOD_SCOPES: dict[str, Optional[list[str]]] = {
    "initialize": None,
    "ping": None,
    "notifications/*": None,
    "tools/list": ["tools:read"],
    "tools/call": ["tools:execute"],
    "resources/list": ["resources:read"],
    "resources/templates/list": ["resources:read"],
    "resources/read": ["resources:read"],
    "resources/subscribe": ["resources:read"],
    "resources/unsubscribe": ["resources:read"],
    "resources/write": ["resources:write"],
    "prompts/list": ["prompts:read"],
    "prompts/get": ["prompts:read"],
    "completion/complete": ["prompts:read"],
    "logging/setLevel": ["admin"],
}


class ConfigError(ValueError):
    pass


@dataclass
class AuthConfig:
    issuer: str
    audience: list[str]
    algorithms: list[str] = field(default_factory=lambda: ["RS256"])
    jwks_url: Optional[str] = None
    public_key_pem: Optional[str] = None
    shared_secret: Optional[str] = None
    leeway_seconds: int = 30
    jwks_cache_seconds: int = 300
    resource_url: Optional[str] = None
    required_claims: list[str] = field(default_factory=lambda: ["exp", "iat", "iss", "aud", "sub"])
    method_scopes: dict[str, Optional[list[str]]] = field(default_factory=lambda: dict(DEFAULT_METHOD_SCOPES))
    tool_scopes: dict[str, list[str]] = field(default_factory=dict)  # extra scopes for specific tools
    deny_unknown_methods: bool = True

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if not self.issuer:
            raise ConfigError("issuer is required")
        if not self.audience:
            raise ConfigError("audience is required")
        algs = set(self.algorithms)
        if not algs:
            raise ConfigError("at least one algorithm must be allowed")
        if "none" in {a.lower() for a in algs}:
            raise ConfigError("the 'none' algorithm is never allowed")
        unknown = algs - ASYMMETRIC - SYMMETRIC
        if unknown:
            raise ConfigError(f"unsupported algorithms: {sorted(unknown)}")
        if algs & SYMMETRIC and algs & ASYMMETRIC:
            # mixing families enables algorithm-confusion attacks (public key used as HMAC secret)
            raise ConfigError("do not mix HMAC (HS*) and asymmetric algorithms in one configuration")
        if algs & SYMMETRIC:
            if not self.shared_secret:
                raise ConfigError("HS* algorithms require shared_secret")
            if len(self.shared_secret.encode()) < 32:
                raise ConfigError("shared_secret must be at least 32 bytes")
        if algs & ASYMMETRIC and not (self.jwks_url or self.public_key_pem):
            raise ConfigError("asymmetric algorithms require jwks_url or public_key_pem")
        if self.leeway_seconds < 0 or self.leeway_seconds > 300:
            raise ConfigError("leeway_seconds must be between 0 and 300")

    def scopes_for(self, method: str, tool_name: Optional[str] = None) -> tuple[bool, list[str]]:
        """Return (known_method, required_scopes) for an MCP method."""
        if method in self.method_scopes:
            scopes = list(self.method_scopes[method] or [])
            known = True
        else:
            known = False
            scopes = []
            for pattern, s in self.method_scopes.items():
                if pattern.endswith("/*") and method.startswith(pattern[:-1]):
                    known, scopes = True, list(s or [])
                    break
        if method == "tools/call" and tool_name and tool_name in self.tool_scopes:
            scopes += [s for s in self.tool_scopes[tool_name] if s not in scopes]
        return known, scopes

    # ------------------------------------------------------------------
    @classmethod
    def load(cls, env: Mapping[str, str] | None = None, path: str | Path | None = None, **overrides) -> "AuthConfig":
        env = os.environ if env is None else env
        data: dict = {}
        path = path or env.get("MCP_AUTH_CONFIG")
        if path:
            with open(path, "rb") as fh:
                data = tomllib.load(fh)

        def pick(key: str, env_key: str):
            return env[env_key] if env.get(env_key) else data.get(key)

        def as_list(v):
            if v is None:
                return None
            return [x.strip() for x in v.split(",") if x.strip()] if isinstance(v, str) else list(v)

        public_key_pem = data.get("public_key_pem")
        key_file = pick("public_key_file", "MCP_AUTH_PUBLIC_KEY_FILE")
        if key_file:
            public_key_pem = Path(key_file).read_text()

        kwargs = dict(
            issuer=pick("issuer", "MCP_AUTH_ISSUER") or "",
            audience=as_list(pick("audience", "MCP_AUTH_AUDIENCE")) or [],
            algorithms=as_list(pick("algorithms", "MCP_AUTH_ALGORITHMS")) or ["RS256"],
            jwks_url=pick("jwks_url", "MCP_AUTH_JWKS_URL"),
            public_key_pem=public_key_pem,
            shared_secret=pick("shared_secret", "MCP_AUTH_SHARED_SECRET"),
            leeway_seconds=int(pick("leeway_seconds", "MCP_AUTH_LEEWAY_SECONDS") or 30),
            jwks_cache_seconds=int(pick("jwks_cache_seconds", "MCP_AUTH_JWKS_CACHE_SECONDS") or 300),
            resource_url=pick("resource_url", "MCP_AUTH_RESOURCE_URL"),
        )
        if "method_scopes" in data:
            ms = dict(DEFAULT_METHOD_SCOPES)
            ms.update({k: (v or None) for k, v in data["method_scopes"].items()})
            kwargs["method_scopes"] = ms
        if "tool_scopes" in data:
            kwargs["tool_scopes"] = {k: list(v) for k, v in data["tool_scopes"].items()}
        if "deny_unknown_methods" in data:
            kwargs["deny_unknown_methods"] = bool(data["deny_unknown_methods"])
        kwargs.update(overrides)
        return cls(**kwargs)
