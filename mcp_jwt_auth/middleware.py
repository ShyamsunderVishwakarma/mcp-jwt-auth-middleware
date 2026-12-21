"""Transport-agnostic JWT authentication middleware for MCP JSON-RPC requests.

Every incoming HTTP request to the MCP endpoint goes through ``AuthMiddleware.process``:

1. parse the JSON-RPC message (a parse error gives 400 / -32700)
2. extract the ``Authorization: Bearer`` token          (missing gives 401 invalid_request)
3. validate signature, alg, iss, aud, exp/nbf/iat       (invalid gives 401 invalid_token)
4. map the MCP method (and tool name) to required scopes (missing scope gives 403 insufficient_scope)
5. call the wrapped MCP application with the authenticated ``Principal``

Failures return an HTTP status and ``WWW-Authenticate`` header as RFC 6750 and the MCP
authorization spec require, and a JSON-RPC 2.0 error object in the body. That way
generic HTTP clients and MCP clients both get a machine-readable answer.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Callable, Optional

from .config import AuthConfig
from .validator import AuthError, Principal, TokenValidator, extract_bearer

audit = logging.getLogger("mcp_jwt_auth.audit")

# JSON-RPC error codes used for auth failures (server-defined range -32000..-32099)
UNAUTHORIZED = -32001
FORBIDDEN = -32003
PARSE_ERROR = -32700
INVALID_REQUEST = -32600

McpApp = Callable[[dict, Principal], Optional[dict]]


@dataclass
class HttpResult:
    status: int
    body: Optional[dict]
    headers: dict[str, str] = field(default_factory=dict)

    def encode(self) -> bytes:
        return b"" if self.body is None else json.dumps(self.body).encode("utf-8")


def _quote(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', "'")


class AuthMiddleware:
    def __init__(self, app: McpApp, config: AuthConfig, validator: Optional[TokenValidator] = None,
                 realm: str = "mcp"):
        self.app = app
        self.config = config
        self.validator = validator or TokenValidator(config)
        self.realm = realm

    @property
    def resource_metadata_url(self) -> Optional[str]:
        if not self.config.resource_url:
            return None
        return self.config.resource_url.rstrip("/") + "/.well-known/oauth-protected-resource"

    # ------------------------------------------------------------------
    def process(self, headers: dict[str, str], body: bytes) -> HttpResult:
        h = {k.lower(): v for k, v in headers.items()}
        try:
            msg = json.loads(body or b"")
        except (json.JSONDecodeError, UnicodeDecodeError):
            return HttpResult(400, _rpc_error(None, PARSE_ERROR, "Parse error"))
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return HttpResult(400, _rpc_error(None, INVALID_REQUEST,
                                              "Invalid Request: expected a single JSON-RPC 2.0 object"))

        rid = msg.get("id")
        method = msg.get("method")
        tool = ((msg.get("params") or {}).get("name") if method == "tools/call" else None)

        # --- authenticate -------------------------------------------------
        try:
            token = extract_bearer(h.get("authorization"))
            principal = self.validator.validate(token)
        except AuthError as e:
            self._audit("deny", None, method, tool, e.oauth_error, e.description)
            return self._failure(rid, e)

        # --- authorize ----------------------------------------------------
        if method is not None:  # responses from the client (e.g. to sampling) carry no method
            known, required = self.config.scopes_for(method, tool)
            if not known and self.config.deny_unknown_methods:
                e = AuthError("insufficient_scope", f"Method '{method}' is not exposed by this server's "
                              "authorization policy", status=403)
                self._audit("deny", principal, method, tool, e.oauth_error, e.description)
                return self._failure(rid, e)
            if required and not principal.has_scopes(required):
                missing = sorted(set(required) - principal.scopes)
                what = f"tool '{tool}'" if tool else f"'{method}'"
                e = AuthError("insufficient_scope", f"Calling {what} requires scope(s): {' '.join(required)} "
                              f"(missing: {' '.join(missing)})", status=403, required_scopes=required)
                self._audit("deny", principal, method, tool, e.oauth_error, e.description)
                return self._failure(rid, e)

        self._audit("allow", principal, method, tool, None, None)
        reply = self.app(msg, principal)
        if reply is None:
            return HttpResult(202, None)  # notification / response accepted
        return HttpResult(200, reply)

    # ------------------------------------------------------------------
    def _failure(self, rid, e: AuthError) -> HttpResult:
        params = [f'realm="{self.realm}"', f'error="{e.oauth_error}"',
                  f'error_description="{_quote(e.description)}"']
        if e.required_scopes:
            params.append(f'scope="{" ".join(e.required_scopes)}"')
        if self.resource_metadata_url:
            params.append(f'resource_metadata="{self.resource_metadata_url}"')
        www = "Bearer " + ", ".join(params)
        code = FORBIDDEN if e.status == 403 else UNAUTHORIZED
        label = "Forbidden" if e.status == 403 else "Unauthorized"
        data = {"error": e.oauth_error, "error_description": e.description, "www_authenticate": www}
        if e.required_scopes:
            data["required_scopes"] = e.required_scopes
        return HttpResult(e.status, _rpc_error(rid, code, f"{label}: {e.description}", data),
                          {"WWW-Authenticate": www})

    def _audit(self, decision: str, p: Optional[Principal], method, tool, error, reason) -> None:
        rec = {"event": "mcp_auth", "decision": decision, "method": method, "tool": tool,
               "sub": p.subject if p else None, "client_id": p.client_id if p else None}
        if error:
            rec.update(error=error, reason=reason)
        # tokens are never logged
        (audit.warning if decision == "deny" else audit.info)(json.dumps(rec))


def _rpc_error(rid, code: int, message: str, data: Optional[dict] = None) -> dict:
    err: dict = {"code": code, "message": message}
    if data:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": rid, "error": err}
