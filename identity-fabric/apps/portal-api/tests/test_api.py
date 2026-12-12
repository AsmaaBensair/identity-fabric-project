"""Tests de portal-api avec de vraies signatures RSA (clé de test locale, pas de Keycloak requis)."""
import sys
import time
import types
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import create_app  # noqa: E402

ISSUER = "http://localhost:8080/realms/workforce"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture()
def client(tmp_path):
    app = create_app({"DB_PATH": str(tmp_path / "t.db"), "OIDC_ISSUER": ISSUER,
                      "OIDC_JWKS_URL": "http://127.0.0.1:9/unused"})
    app.validator._jwks.get_signing_key_from_jwt = lambda _t: types.SimpleNamespace(key=KEY.public_key())
    return app.test_client()


def token(roles=(), tenant="fabric", user="alice.martin", status="active", aud="portal-api",
          iss=ISSUER, exp_in=300, key=KEY, alg="RS256", dept="Finance"):
    now = int(time.time())
    claims = {"sub": f"id-{user}", "preferred_username": user, "name": user, "email": f"{user}@x.io",
              "roles": list(roles), "tenant": tenant, "department": dept, "account_status": status,
              "aud": aud, "iss": iss, "iat": now, "exp": now + exp_in}
    return jwt.encode(claims, key, algorithm=alg)


def get(client, path, tok=None, **kw):
    headers = {"Authorization": f"Bearer {tok}"} if tok else {}
    return client.get(path, headers=headers, **kw)


# ----------------------------------------------------------------- authentification
def test_public_endpoints(client):
    assert client.get("/").status_code == 200
    assert client.get("/healthz").json == {"status": "ok"}


def test_missing_token_is_401_with_challenge(client):
    r = get(client, "/api/v1/me")
    assert r.status_code == 401
    assert r.headers["WWW-Authenticate"].startswith("Bearer")


@pytest.mark.parametrize("kwargs, reason", [
    ({"aud": "other-api"}, "invalid_audience"),
    ({"iss": "http://evil/realms/workforce"}, "invalid_issuer"),
    ({"exp_in": -120}, "token_expired"),
    ({"key": OTHER_KEY}, "invalid_token"),
])
def test_invalid_tokens_are_rejected(client, kwargs, reason):
    # la clé « OTHER_KEY » signe correctement mais n'est pas celle du realm -> signature invalide
    if "key" in kwargs:
        client.application.validator._jwks.get_signing_key_from_jwt = \
            lambda _t: types.SimpleNamespace(key=KEY.public_key())
    r = get(client, "/api/v1/me", token(**kwargs))
    assert r.status_code == 401
    assert r.json["title"] == reason


def test_unsigned_and_hmac_tokens_are_rejected(client):
    now = int(time.time())
    claims = {"sub": "x", "iss": ISSUER, "aud": "portal-api", "iat": now, "exp": now + 100}
    assert get(client, "/api/v1/me", jwt.encode(claims, None, algorithm="none")).status_code == 401
    assert get(client, "/api/v1/me", jwt.encode(claims, "secret" * 8, algorithm="HS256")).status_code == 401


def test_me_returns_identity(client):
    r = get(client, "/api/v1/me", token(["finance-user", "offline_access"]))
    assert r.status_code == 200
    assert r.json["username"] == "alice.martin"
    assert r.json["roles"] == ["finance-user"]  # rôles techniques masqués
    assert r.json["tenant"] == "fabric"


def test_suspended_account_is_blocked_even_with_valid_token(client):
    r = get(client, "/api/v1/me", token(status="suspended"))
    assert r.status_code == 403 and r.json["title"] == "account_blocked"


# ----------------------------------------------------------------- autorisation
def test_finance_requires_role_and_internal_tenant(client):
    assert get(client, "/api/v1/finance/invoices", token([])).status_code == 403
    assert get(client, "/api/v1/finance/invoices", token(["finance-user"], tenant="acme")).status_code == 403
    r = get(client, "/api/v1/finance/invoices", token(["finance-user"]))
    assert r.status_code == 200 and len(r.json["items"]) == 4


def test_tenant_isolation_on_projects(client):
    acme = get(client, "/api/v1/projects", token(["tenant-admin"], tenant="acme", user="alice.acme")).json
    assert acme["scope"] == "acme" and {p["tenant"] for p in acme["items"]} == {"acme"}
    staff = get(client, "/api/v1/projects", token(["employees"])).json
    assert staff["scope"] == "fabric" and {p["tenant"] for p in staff["items"]} == {"fabric"}
    boss = get(client, "/api/v1/projects", token(["managers"])).json
    assert boss["scope"] == "all-tenants" and {p["tenant"] for p in boss["items"]} == {"fabric", "acme", "globex"}


def test_partner_cannot_see_all_tenants_even_with_admin_role_name(client):
    # un it-admin « importé » depuis un tenant partenaire n'est pas interne
    r = get(client, "/api/v1/projects", token(["it-admin"], tenant="acme")).json
    assert r["scope"] == "acme"


def test_create_project_is_forced_into_callers_tenant(client):
    h = {"Authorization": "Bearer " + token(["tenant-admin"], tenant="acme", user="alice.acme")}
    r = client.post("/api/v1/projects", json={"name": "Nouveau chantier", "tenant": "globex"}, headers=h)
    assert r.status_code == 201 and r.json["tenant"] == "acme" and r.json["owner"] == "alice.acme"
    assert client.post("/api/v1/projects", json={"name": "x"}, headers=h).status_code == 422
    user = {"Authorization": "Bearer " + token(["tenant-user"], tenant="acme")}
    assert client.post("/api/v1/projects", json={"name": "Interdit"}, headers=user).status_code == 403


def test_admin_access_log_is_restricted_and_records_decisions(client):
    get(client, "/api/v1/finance/invoices", token([]))  # un refus
    assert get(client, "/api/v1/admin/access-log", token(["managers"])).status_code == 403
    r = get(client, "/api/v1/admin/access-log", token(["iam-admin"], user="carol.benali"))
    assert r.status_code == 200
    assert r.json["summary"].get("deny", 0) >= 2
    assert any(i["path"] == "/api/v1/finance/invoices" and i["decision"] == "deny" for i in r.json["items"])
