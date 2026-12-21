"""JWT validation: signature, algorithm allow-list, standard claims, scopes."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

import jwt

from .config import AuthConfig
from .jwks import JWKSError, JWKSKeyResolver

log = logging.getLogger("mcp_jwt_auth.validator")


class AuthError(Exception):
    """Authentication/authorization failure, mapped to RFC 6750 error codes.

    ``oauth_error`` is one of: invalid_request, invalid_token, insufficient_scope.
    """

    def __init__(self, oauth_error: str, description: str, *, status: int = 401,
                 required_scopes: Optional[list[str]] = None):
        super().__init__(description)
        self.oauth_error = oauth_error
        self.description = description
        self.status = status
        self.required_scopes = required_scopes or []


@dataclass(frozen=True)
class Principal:
    subject: str
    scopes: frozenset[str]
    client_id: Optional[str]
    claims: dict = field(repr=False, hash=False, compare=False)

    def has_scopes(self, required: list[str]) -> bool:
        return set(required) <= self.scopes


def extract_bearer(authorization: Optional[str]) -> str:
    if not authorization:
        raise AuthError("invalid_request", "Missing Authorization header (expected 'Bearer <token>')")
    parts = authorization.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise AuthError("invalid_request", "Authorization header must use the Bearer scheme")
    return parts[1].strip()


def parse_scopes(claims: dict) -> frozenset[str]:
    """Support ``scope`` (space-separated, RFC 8693/9068), ``scp`` (list or string) and ``permissions``."""
    found: set[str] = set()
    for key in ("scope", "scp", "permissions"):
        v = claims.get(key)
        if isinstance(v, str):
            found.update(v.split())
        elif isinstance(v, (list, tuple)):
            found.update(str(x) for x in v)
    return frozenset(found)


class TokenValidator:
    def __init__(self, config: AuthConfig, key_resolver: Optional[JWKSKeyResolver] = None,
                 clock: Callable[[], float] = time.time):
        self.config = config
        self._clock = clock
        self._resolver = key_resolver
        if self._resolver is None and config.jwks_url:
            self._resolver = JWKSKeyResolver(config.jwks_url, cache_seconds=config.jwks_cache_seconds)

    def _key_for(self, header: dict):
        alg = header.get("alg")
        if alg in ("HS256", "HS384", "HS512"):
            return self.config.shared_secret
        if self.config.public_key_pem:
            return self.config.public_key_pem
        if self._resolver is None:
            raise AuthError("invalid_token", "No verification key configured")
        try:
            return self._resolver.get_key(header.get("kid"))
        except JWKSError as e:
            raise AuthError("invalid_token", f"Signing key not recognised: {e}") from None

    def validate(self, token: str) -> Principal:
        cfg = self.config
        if token.count(".") != 2:
            raise AuthError("invalid_token", "Malformed token: expected three dot-separated segments")
        try:
            header = jwt.get_unverified_header(token)
        except jwt.DecodeError:
            raise AuthError("invalid_token", "Malformed token: header is not valid base64url JSON") from None

        alg = header.get("alg")
        if alg not in cfg.algorithms:  # checked BEFORE choosing a key (prevents alg confusion / 'none')
            raise AuthError("invalid_token", f"Token algorithm '{alg}' is not allowed")
        if header.get("typ") and header["typ"].lower() not in ("jwt", "at+jwt", "application/at+jwt"):
            raise AuthError("invalid_token", f"Unexpected token type '{header['typ']}'")

        key = self._key_for(header)
        try:
            claims = self._decode(token, key)
        except jwt.ExpiredSignatureError:
            raise AuthError("invalid_token", "Token has expired") from None
        except jwt.ImmatureSignatureError:
            raise AuthError("invalid_token", "Token is not valid yet (nbf/iat in the future)") from None
        except jwt.InvalidAudienceError:
            raise AuthError("invalid_token", f"Token audience is not accepted (expected one of {cfg.audience})") from None
        except jwt.InvalidIssuerError:
            raise AuthError("invalid_token", f"Token issuer is not trusted (expected {cfg.issuer})") from None
        except jwt.MissingRequiredClaimError as e:
            raise AuthError("invalid_token", f"Token is missing required claim '{e.claim}'") from None
        except jwt.InvalidSignatureError:
            raise AuthError("invalid_token", "Token signature is invalid") from None
        except jwt.InvalidAlgorithmError:
            raise AuthError("invalid_token", "Token algorithm is not allowed") from None
        except jwt.DecodeError as e:
            raise AuthError("invalid_token", f"Malformed token: {e}") from None
        except jwt.PyJWTError as e:
            raise AuthError("invalid_token", f"Invalid token: {e}") from None

        return Principal(subject=str(claims["sub"]), scopes=parse_scopes(claims),
                         client_id=claims.get("client_id") or claims.get("azp"), claims=claims)

    def _decode(self, token: str, key) -> dict:
        """PyJWT verifies signature, algorithm, iss, aud and required claims; time-based
        claims are checked against our (injectable) clock with the configured leeway."""
        cfg = self.config
        claims = jwt.decode(token, key=key, algorithms=cfg.algorithms, audience=cfg.audience, issuer=cfg.issuer,
                            options={"require": cfg.required_claims, "verify_exp": False, "verify_nbf": False,
                                     "verify_iat": False})
        now, leeway = self._clock(), cfg.leeway_seconds
        if "exp" in claims and now > float(claims["exp"]) + leeway:
            raise jwt.ExpiredSignatureError()
        if "nbf" in claims and now < float(claims["nbf"]) - leeway:
            raise jwt.ImmatureSignatureError()
        if "iat" in claims and now < float(claims["iat"]) - leeway:
            raise jwt.ImmatureSignatureError()
        return claims
