import base64
import json
import threading
import urllib.error
import urllib.request

import jwt
import pytest

from conftest import AUD, ISS, bearer, public_pem, rpc
from mcp_jwt_auth import AuthConfig, AuthError, ConfigError, TokenValidator
from mcp_jwt_auth.middleware import FORBIDDEN, UNAUTHORIZED
from mcp_jwt_auth.server import build_server
from mcp_jwt_auth.validator import extract_bearer, parse_scopes


# ---------------------------------------------------------------- validation
def test_valid_token_is_accepted(validator, make_token):
    p = validator.validate(make_token("tools:read resources:read"))
    assert p.subject == "agent-1" and p.client_id == "client-a"
    assert p.scopes == {"tools:read", "resources:read"}


@pytest.mark.parametrize("token,needle", [
    ("garbage", "three dot-separated"),
    ("a.b", "three dot-separated"),
    ("!!!.???.###", "Malformed"),
    (base64.urlsafe_b64encode(b'{"alg":"RS256"}').decode().rstrip("=") + ".e30.c2ln", "signature"),
])
def test_malformed_tokens_rejected(validator, token, needle):
    with pytest.raises(AuthError) as e:
        validator.validate(token)
    assert e.value.oauth_error == "invalid_token" and needle in e.value.description


def test_expired_rejected_but_leeway_respected(validator, make_token, clock):
    tok = make_token(exp_in=60)
    clock.t += 60 + 29  # within 30s leeway
    validator.validate(tok)
    clock.t += 2
    with pytest.raises(AuthError, match="expired"):
        validator.validate(tok)


def test_not_yet_valid_rejected(validator, make_token):
    with pytest.raises(AuthError, match="not valid yet"):
        validator.validate(make_token(nbf_in=120))


@pytest.mark.parametrize("claim,value,needle", [
    ("iss", "https://evil.example.com", "issuer"),
    ("aud", "https://another-api", "audience"),
])
def test_wrong_issuer_or_audience(validator, make_token, claim, value, needle):
    with pytest.raises(AuthError, match=needle):
        validator.validate(make_token(**{claim: value}))


def test_audience_list_containing_us_is_accepted(validator, make_token):
    validator.validate(make_token(aud=["https://other", AUD]))


@pytest.mark.parametrize("missing", ["exp", "sub", "iat"])
def test_required_claims(validator, make_token, missing):
    with pytest.raises(AuthError, match=f"missing required claim '{missing}'"):
        validator.validate(make_token(drop=(missing,)))


def test_signature_from_wrong_key_rejected(validator, make_token, keys):
    with pytest.raises(AuthError, match="signature is invalid"):
        validator.validate(make_token(key=keys["attacker"]))  # claims kid k1, signed by attacker


def test_alg_none_rejected(validator, clock):
    tok = jwt.encode({"iss": ISS, "aud": AUD, "sub": "x", "iat": int(clock.t), "exp": int(clock.t) + 60},
                     None, algorithm="none")
    with pytest.raises(AuthError, match="algorithm 'none' is not allowed"):
        validator.validate(tok)


def test_algorithm_confusion_attack_rejected(validator, keys, clock):
    # Attacker signs HS256 using the server's *public key* as the HMAC secret.
    pem = public_pem(keys["k1"]).encode()
    header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "kid": "k1"}).encode()).rstrip(b"=")
    body = base64.urlsafe_b64encode(json.dumps({"iss": ISS, "aud": AUD, "sub": "x", "iat": int(clock.t),
                                                "exp": int(clock.t) + 60}).encode()).rstrip(b"=")
    import hashlib, hmac
    sig = base64.urlsafe_b64encode(hmac.new(pem, header + b"." + body, hashlib.sha256).digest()).rstrip(b"=")
    with pytest.raises(AuthError, match="HS256' is not allowed"):
        validator.validate((header + b"." + body + b"." + sig).decode())


def test_key_rotation_refreshes_jwks_once(validator, make_token, jwks_endpoint, keys, clock):
    validator.validate(make_token(kid="k1"))
    assert jwks_endpoint.calls == 1
    jwks_endpoint.published["k2"] = keys["k2"]  # IdP rotates
    clock.t += 11  # past min_refresh_seconds
    validator.validate(make_token(kid="k2"))
    assert jwks_endpoint.calls == 2
    with pytest.raises(AuthError, match="not recognised"):
        validator.validate(make_token(kid="unknown", key=keys["k1"]))
    assert jwks_endpoint.calls == 2  # refresh is rate-limited


def test_shared_secret_hs256(clock):
    secret = "s" * 40
    cfg = AuthConfig(issuer=ISS, audience=[AUD], algorithms=["HS256"], shared_secret=secret)
    v = TokenValidator(cfg, clock=clock)
    good = jwt.encode({"iss": ISS, "aud": AUD, "sub": "svc", "iat": int(clock.t), "exp": int(clock.t) + 60,
                       "scp": ["tools:read"]}, secret, algorithm="HS256")
    assert v.validate(good).scopes == {"tools:read"}
    bad = jwt.encode({"iss": ISS, "aud": AUD, "sub": "svc", "iat": int(clock.t), "exp": int(clock.t) + 60},
                     "x" * 40, algorithm="HS256")
    with pytest.raises(AuthError, match="signature"):
        v.validate(bad)


def test_static_public_key(keys, make_token, clock):
    cfg = AuthConfig(issuer=ISS, audience=[AUD], public_key_pem=public_pem(keys["k1"]))
    assert TokenValidator(cfg, clock=clock).validate(make_token()).subject == "agent-1"


def test_parse_scope_formats():
    assert parse_scopes({"scope": "a b"}) == {"a", "b"}
    assert parse_scopes({"scp": ["a", "c"]}) == {"a", "c"}
    assert parse_scopes({"permissions": ["p"], "scope": "a"}) == {"a", "p"}


@pytest.mark.parametrize("header", [None, "", "Basic abc", "Bearer", "Bearer   ", "Token x.y.z"])
def test_extract_bearer_rejects(header):
    with pytest.raises(AuthError) as e:
        extract_bearer(header)
    assert e.value.oauth_error == "invalid_request"


def test_extract_bearer_case_insensitive():
    assert extract_bearer("bearer a.b.c") == "a.b.c"


# ---------------------------------------------------------------- config
@pytest.mark.parametrize("kwargs,needle", [
    ({"algorithms": ["none"]}, "'none'"),
    ({"algorithms": ["RS256", "HS256"], "shared_secret": "s" * 40}, "do not mix"),
    ({"algorithms": ["HS256"], "shared_secret": "short"}, "32 bytes"),
    ({"algorithms": ["RS256"], "jwks_url": None}, "jwks_url or public_key_pem"),
    ({"audience": []}, "audience"),
    ({"algorithms": ["XX999"]}, "unsupported"),
])
def test_config_rejects_insecure_settings(kwargs, needle):
    base = dict(issuer=ISS, audience=[AUD], algorithms=["RS256"], jwks_url="https://x/jwks")
    base.update(kwargs)
    with pytest.raises(ConfigError, match=needle):
        AuthConfig(**base)


def test_config_from_env_and_toml(tmp_path):
    toml = tmp_path / "auth.toml"
    toml.write_text('issuer = "https://from-file"\naudience = ["a1"]\njwks_url = "https://f/jwks"\n'
                    '[tool_scopes]\nadd_note = ["notes:write"]\n[method_scopes]\n"tools/list" = []\n')
    cfg = AuthConfig.load(env={"MCP_AUTH_CONFIG": str(toml), "MCP_AUTH_AUDIENCE": "a2, a3",
                               "MCP_AUTH_LEEWAY_SECONDS": "5"})
    assert cfg.issuer == "https://from-file"  # from file
    assert cfg.audience == ["a2", "a3"]  # env wins
    assert cfg.leeway_seconds == 5
    assert cfg.scopes_for("tools/call", "add_note") == (True, ["tools:execute", "notes:write"])
    assert cfg.scopes_for("tools/list") == (True, [])
    assert cfg.scopes_for("notifications/progress") == (True, [])
    assert cfg.scopes_for("made/up")[0] is False


# ---------------------------------------------------------------- middleware
def call(mw, body, headers=None):
    r = mw.process(headers or {}, body)
    return r.status, r.headers, r.body


def test_missing_token_gives_401_with_mcp_error(middleware):
    status, headers, body = call(middleware, rpc("tools/list", rid=42))
    assert status == 401
    assert headers["WWW-Authenticate"].startswith('Bearer realm="mcp", error="invalid_request"')
    assert 'resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"' in headers["WWW-Authenticate"]
    assert body["jsonrpc"] == "2.0" and body["id"] == 42
    assert body["error"]["code"] == UNAUTHORIZED and body["error"]["data"]["error"] == "invalid_request"


def test_expired_token_gives_401_invalid_token(middleware, make_token):
    status, headers, body = call(middleware, rpc("tools/list"), bearer(make_token(exp_in=-100)))
    assert status == 401 and 'error="invalid_token"' in headers["WWW-Authenticate"]
    assert body["error"]["message"] == "Unauthorized: Token has expired"


@pytest.mark.parametrize("method,params,scope,ok", [
    ("tools/list", None, "tools:read", True),
    ("tools/list", None, "resources:read", False),
    ("tools/call", {"name": "search_notes", "arguments": {}}, "tools:execute", True),
    ("tools/call", {"name": "add_note", "arguments": {"text": "x"}}, "tools:execute", False),
    ("tools/call", {"name": "add_note", "arguments": {"text": "x"}}, "tools:execute notes:write", True),
    ("tools/call", {"name": "delete_note", "arguments": {"id": 1}}, "tools:execute notes:write", False),
    ("resources/list", None, "resources:read", True),
    ("resources/read", {"uri": "note://1"}, "tools:read", False),
    ("resources/read", {"uri": "note://1"}, "resources:read", True),
    ("resources/write", {"uri": "note://1", "text": "y"}, "resources:read", False),
    ("resources/write", {"uri": "note://1", "text": "y"}, "resources:write", True),
    ("initialize", {"protocolVersion": "2025-06-18"}, "", True),  # authenticated, no scope needed
    ("ping", None, "", True),
])
def test_scope_enforcement_across_tools_and_resources(middleware, make_token, method, params, scope, ok):
    status, headers, body = call(middleware, rpc(method, params), bearer(make_token(scope)))
    if ok:
        assert status == 200 and "result" in body, body
    else:
        assert status == 403
        assert 'error="insufficient_scope"' in headers["WWW-Authenticate"]
        assert 'scope="' in headers["WWW-Authenticate"]
        assert body["error"]["code"] == FORBIDDEN and body["error"]["data"]["required_scopes"]


def test_unknown_method_denied_by_default(middleware, make_token):
    status, _, body = call(middleware, rpc("admin/shutdown"), bearer(make_token("admin")))
    assert status == 403 and "not exposed" in body["error"]["message"]


def test_notifications_require_auth_and_return_202(middleware, make_token):
    note = json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode()
    assert call(middleware, note)[0] == 401
    status, _, body = call(middleware, note, bearer(make_token("")))
    assert status == 202 and body is None


def test_bad_json_and_batches(middleware, make_token):
    assert call(middleware, b"{nope", bearer(make_token()))[2]["error"]["code"] == -32700
    assert call(middleware, b"[]", bearer(make_token()))[2]["error"]["code"] == -32600


def test_app_receives_principal(middleware, make_token):
    tok = make_token("tools:execute notes:write", sub="agent-xyz")
    call(middleware, rpc("tools/call", {"name": "add_note", "arguments": {"text": "attributed"}}), bearer(tok))
    assert middleware.app._notes[2]["author"] == "agent-xyz"


def test_audit_log_never_contains_token(middleware, make_token, caplog):
    tok = make_token("resources:read")
    caplog.set_level("INFO", logger="mcp_jwt_auth.audit")
    call(middleware, rpc("tools/list"), bearer(tok))
    call(middleware, rpc("resources/list"), bearer(tok))
    assert '"decision": "deny"' in caplog.text and '"decision": "allow"' in caplog.text
    assert tok not in caplog.text and tok.split(".")[2] not in caplog.text


# ---------------------------------------------------------------- HTTP server
def test_http_server_end_to_end(config, validator, make_token):
    srv = build_server("127.0.0.1", 0, config)
    srv.RequestHandlerClass  # noqa
    # inject the test validator (fake JWKS + clock)
    import mcp_jwt_auth.server as server_mod
    from mcp_jwt_auth import AuthMiddleware
    from mcp_jwt_auth.app import NotesApp
    srv.RequestHandlerClass = server_mod.make_handler(AuthMiddleware(NotesApp(), config, validator=validator))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        def post(token):
            req = urllib.request.Request(f"{base}/mcp", data=rpc("tools/list"), method="POST",
                                         headers={"Content-Type": "application/json", **(bearer(token) if token else {})})
            try:
                with urllib.request.urlopen(req) as r:
                    return r.status, dict(r.headers), json.loads(r.read())
            except urllib.error.HTTPError as e:
                return e.code, dict(e.headers), json.loads(e.read())

        s, h, b = post(None)
        assert s == 401 and "WWW-Authenticate" in h and b["error"]["code"] == UNAUTHORIZED
        s, h, b = post(make_token("tools:read"))
        assert s == 200 and len(b["result"]["tools"]) == 3
        with urllib.request.urlopen(f"{base}/.well-known/oauth-protected-resource") as r:
            meta = json.loads(r.read())
        assert meta["authorization_servers"] == [ISS] and "tools:read" in meta["scopes_supported"]
        with urllib.request.urlopen(f"{base}/healthz") as r:
            assert r.status == 200
    finally:
        srv.shutdown()
