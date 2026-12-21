"""JWKS key resolution with caching and safe refresh on key rotation."""

from __future__ import annotations

import json
import logging
import threading
import time
import urllib.request
from typing import Callable, Optional

import jwt
from jwt import PyJWK

log = logging.getLogger("mcp_jwt_auth.jwks")


def http_fetch(url: str, timeout: float = 5.0) -> dict:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "mcp-jwt-auth"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (URL comes from config)
        return json.loads(resp.read().decode("utf-8"))


class JWKSError(Exception):
    pass


class JWKSKeyResolver:
    """Resolves a signing key by ``kid``.

    Keys are cached for ``cache_seconds``. If a token carries an unknown ``kid`` (the
    issuer rotated keys), the JWKS is re-fetched at most once per ``min_refresh_seconds``,
    so random kids cannot be used to hammer the identity provider.
    """

    def __init__(self, url: str, cache_seconds: int = 300, min_refresh_seconds: float = 10.0,
                 fetch: Callable[[str], dict] = http_fetch, clock: Callable[[], float] = time.monotonic):
        self.url = url
        self.cache_seconds = cache_seconds
        self.min_refresh_seconds = min_refresh_seconds
        self._fetch = fetch
        self._clock = clock
        self._keys: dict[str, PyJWK] = {}
        self._fetched_at: Optional[float] = None
        self._lock = threading.Lock()
        self.fetch_count = 0

    def _refresh(self) -> None:
        try:
            data = self._fetch(self.url)
        except Exception as e:  # network / JSON errors
            raise JWKSError(f"could not fetch JWKS: {e}") from e
        keys: dict[str, PyJWK] = {}
        for k in data.get("keys", []):
            if k.get("use", "sig") != "sig":
                continue
            try:
                keys[k.get("kid", "")] = PyJWK(k)
            except jwt.PyJWTError as e:
                log.warning("skipping unusable JWK kid=%s: %s", k.get("kid"), e)
        self._keys = keys
        self._fetched_at = self._clock()
        self.fetch_count += 1
        log.info("fetched JWKS from %s (%d signing keys)", self.url, len(keys))

    def get_key(self, kid: Optional[str]):
        with self._lock:
            now = self._clock()
            stale = self._fetched_at is None or now - self._fetched_at > self.cache_seconds
            if stale:
                self._refresh()
            key = self._keys.get(kid or "")
            if key is None and not stale and now - (self._fetched_at or 0) >= self.min_refresh_seconds:
                self._refresh()  # possible key rotation
                key = self._keys.get(kid or "")
            if key is None and kid is None and len(self._keys) == 1:
                key = next(iter(self._keys.values()))
            if key is None:
                raise JWKSError(f"no signing key found for kid={kid!r}")
            return key.key
