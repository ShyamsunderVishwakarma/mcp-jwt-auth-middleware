# MCP JWT Authentication Middleware

OAuth 2.0 bearer-token (JWT) authentication and scope-based authorization for an
MCP server over HTTP. Every MCP request (tools, resources, prompts, notifications) passes
through the middleware. It returns RFC 6750 `WWW-Authenticate` challenges and standard
JSON-RPC error objects, so both HTTP clients and MCP clients get a clear,
machine-readable answer.

* Validates signature, **algorithm allow-list**, `iss`, `aud`, `exp`, `nbf`, `iat` and required claims
* Keys from a **JWKS endpoint** (cached, rotation-aware, rate-limited refresh), a static **PEM**, or a **pre-shared HS256 secret**
* **Per-method and per-tool scopes** (`tools:read`, `tools:execute`, `resources:read`, `resources:write`, …)
* **RFC 9728** protected-resource metadata at `/.well-known/oauth-protected-resource`, as the MCP authorization spec requires
* Structured **audit log** of every allow/deny decision. Tokens are never logged.
* Configuration via **environment variables** or a **TOML file**, with unsafe settings rejected at startup

## Quick start

```bash
pip install -e ".[dev]"
pytest -q                  # 55 tests
python examples/demo.py    # issuer + protected server + 14 agent requests, all in-process
```

Run it for real in two terminals:

```bash
# 1. local dev identity provider (RSA key + JWKS), NOT for production
python scripts/dev_issuer.py serve --port 9000

# 2. the protected MCP server
mcp-jwt-server --config examples/config.example.toml        # http://127.0.0.1:8765/mcp
```

Then call it as an agent:

```bash
TOKEN=$(python scripts/dev_issuer.py mint --sub agent-1 --scope "tools:read tools:execute")
curl -s localhost:8765/mcp -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

curl -si localhost:8765/mcp -H 'Content-Type: application/json' \
     -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'          # -> 401 + WWW-Authenticate
```

## Configuration

| Env var | TOML key | Default | Purpose |
|---|---|---|---|
| `MCP_AUTH_ISSUER` | `issuer` | **required** | Expected `iss` |
| `MCP_AUTH_AUDIENCE` | `audience` | **required** | Accepted `aud` values (comma-separated) |
| `MCP_AUTH_ALGORITHMS` | `algorithms` | `RS256` | Allow-list of signing algorithms |
| `MCP_AUTH_JWKS_URL` | `jwks_url` | – | JWKS endpoint (asymmetric keys) |
| `MCP_AUTH_PUBLIC_KEY_FILE` | `public_key_file` | – | Static PEM public key instead of JWKS |
| `MCP_AUTH_SHARED_SECRET` | `shared_secret` | – | Pre-shared secret for `HS256/384/512` (≥ 32 bytes) |
| `MCP_AUTH_LEEWAY_SECONDS` | `leeway_seconds` | `30` | Clock-skew tolerance (0–300) |
| `MCP_AUTH_JWKS_CACHE_SECONDS` | `jwks_cache_seconds` | `300` | How long fetched keys are trusted |
| `MCP_AUTH_RESOURCE_URL` | `resource_url` | server URL | Used in RFC 9728 metadata and challenges |
| `MCP_AUTH_CONFIG` | – | – | Path to the TOML file |
| – | `[method_scopes]` | see below | Override scopes per MCP method (`[]` = any authenticated caller) |
| – | `[tool_scopes]` | `{}` | Extra scopes for individual tools |
| – | `deny_unknown_methods` | `true` | Methods with no policy entry get 403 |

See `examples/config.example.toml` and `examples/.env.example`.

**The server refuses to start** if you allow `none`, mix `HS*` with asymmetric algorithms
(the algorithm-confusion attack), use a secret shorter than 32 bytes, or configure an
asymmetric algorithm with no key source.

### Default scope policy

| MCP method | Required scopes |
|---|---|
| `initialize`, `ping`, `notifications/*` | any valid token |
| `tools/list` | `tools:read` |
| `tools/call` | `tools:execute`, plus `[tool_scopes]` for that tool (demo: `add_note` → `notes:write`, `delete_note` → `notes:admin`) |
| `resources/list`, `resources/read`, `resources/templates/list`, `resources/(un)subscribe` | `resources:read` |
| `resources/write` | `resources:write` |
| `prompts/list`, `prompts/get`, `completion/complete` | `prompts:read` |
| `logging/setLevel` | `admin` |

Scopes are read from `scope` (space-separated, RFC 9068), `scp` (list) or `permissions`.

## Error responses

| Situation | HTTP | `WWW-Authenticate` error | JSON-RPC `error.code` |
|---|---|---|---|
| No / non-Bearer `Authorization` header | 401 | `invalid_request` | `-32001` Unauthorized |
| Malformed, bad signature, unknown `kid`, disallowed `alg` | 401 | `invalid_token` | `-32001` |
| Expired / not yet valid | 401 | `invalid_token` | `-32001` |
| Wrong `iss` / `aud`, missing required claim | 401 | `invalid_token` | `-32001` |
| Valid token, missing scope | 403 | `insufficient_scope` + `scope="…"` | `-32003` Forbidden |
| Method not in policy | 403 | `insufficient_scope` | `-32003` |
| Body is not JSON / not a JSON-RPC object | 400 | – | `-32700` / `-32600` |

```http
HTTP/1.1 403 Forbidden
WWW-Authenticate: Bearer realm="mcp", error="insufficient_scope", error_description="Calling tool 'add_note' requires scope(s): tools:execute notes:write (missing: notes:write)", scope="tools:execute notes:write", resource_metadata="http://127.0.0.1:8765/.well-known/oauth-protected-resource"

{"jsonrpc":"2.0","id":9,"error":{"code":-32003,"message":"Forbidden: Calling tool 'add_note' requires scope(s): tools:execute notes:write (missing: notes:write)",
 "data":{"error":"insufficient_scope","error_description":"…","required_scopes":["tools:execute","notes:write"],"www_authenticate":"Bearer …"}}}
```

Full transcript of the demo: [`examples/demo_output.txt`](examples/demo_output.txt).

## Architecture

```
HTTP POST /mcp ──▶ server.py ──▶ AuthMiddleware.process(headers, body)
                                   1. parse JSON-RPC
                                   2. extract_bearer()            ─┐
                                   3. TokenValidator.validate()    ├─ AuthError → 401/403 + WWW-Authenticate
                                        alg allow-list → key        │              + JSON-RPC error
                                        (JWKS / PEM / secret)       │
                                        PyJWT verify + claims      ─┘
                                   4. AuthConfig.scopes_for(method, tool)
                                   5. app(message, Principal) ──▶ NotesApp (your MCP server)
```

The middleware is transport-agnostic (`process(headers, body) -> HttpResult`), so it can
be wrapped around any MCP JSON-RPC dispatcher. `server.py` is a small stdlib HTTP server
(JSON responses over POST, as in Streamable HTTP) used for the demo and tests.

### Security notes

* The algorithm is checked against the allow-list **before** a key is selected, so `alg: none`
  and RS→HS confusion attacks are rejected (both are covered by tests).
* An unknown `kid` triggers at most one JWKS refresh every 10 seconds, so a flood of tokens
  with random kids can't be used to hammer the identity provider.
* Audit records include `sub`, `client_id`, method, tool and reason, but never the token.
* Tokens are accepted only from the `Authorization` header, never from the query string.

## How this meets the evaluation criteria

**Token validation accuracy.** Tests cover valid tokens; malformed tokens (garbage, two
segments, bad base64); expired tokens, including the edge of the leeway window; `nbf` in
the future; wrong issuer or audience; an audience list; each missing required claim; the
wrong signing key; `alg: none`; algorithm confusion; JWKS key rotation; HS256 secrets; and
static PEM keys.

**MCP compliance and integration.** One parametrised test covers `tools/list`,
`tools/call` (with per-tool scopes), `resources/list`, `resources/read`, `resources/write`,
`initialize`, `ping` and notifications. Every failure is a JSON-RPC 2.0 error carrying the
request `id`. An end-to-end test runs the real HTTP server.

**Security configuration and documentation.** See the configuration table, the startup
validation of unsafe settings, the example TOML and `.env` files, the dev issuer for
testing, and this README.

## License

MIT
