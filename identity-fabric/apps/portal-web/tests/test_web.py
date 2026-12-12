"""Tests de portal-web : sessions, CSRF, contrôle d'accès par rôle, OIDC (callback/logout/refresh) et en-têtes de sécurité.
Aucun Keycloak requis : l'API et les échanges OIDC sont remplacés par des doubles de test."""
import re
import sys
import time
from pathlib import Path

import jwt
import pytest
from cachelib import SimpleCache

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import auth, create_app  # noqa: E402
from app.api import ApiResult  # noqa: E402


class FakeApi:
    """Remplace portal-api : réponses prédéfinies par chemin, appels enregistrés."""
    def __init__(self):
        self.routes, self.calls = {}, []

    def call(self, method, path, token, **kw):
        self.calls.append((method, path, token, kw))
        res = self.routes.get((method, path), ApiResult(404, {}))
        return res.pop(0) if isinstance(res, list) else res


NEWS = ApiResult(200, {"items": [{"title": "Annonce", "body": "Texte", "published_at": 1.0}]})
PROJECTS = ApiResult(200, {"scope": "fabric", "items": [
    {"id": 1, "tenant": "fabric", "name": "Migration SSO", "status": "active", "owner": "bob.durand", "created_at": 1.0}]})
INVOICES = ApiResult(200, {"total": 100.0, "items": [
    {"reference": "FAC-1", "customer": "ACME", "amount": 100.0, "currency": "EUR", "status": "paid"}]})
LOG = ApiResult(200, {"summary": {"allow": 3, "deny": 1}, "items": []})


@pytest.fixture()
def app():
    app = create_app({"TESTING": True, "SECRET_KEY": "test", "SESSION_CACHELIB": SimpleCache(),
                      "OIDC_DISCOVERY_URL": "http://127.0.0.1:9/never"})
    app.api = FakeApi()
    app.api.routes = {("GET", "/api/v1/announcements"): NEWS, ("GET", "/api/v1/projects"): PROJECTS,
                      ("GET", "/api/v1/finance/invoices"): INVOICES, ("GET", "/api/v1/admin/access-log"): LOG}
    return app


@pytest.fixture()
def client(app):
    return app.test_client()


def access_token(roles=(), tenant="fabric", exp_in=300):
    now = int(time.time())
    return jwt.encode({"sub": "u1", "preferred_username": "alice.martin", "roles": list(roles), "tenant": tenant,
                       "iss": "http://localhost:8080/realms/workforce", "aud": "portal-api",
                       "iat": now, "exp": now + exp_in}, "k", algorithm="HS256")


def sign_in(client, roles=("employees",), tenant="fabric", status="active", expires_in=300, refresh="r1"):
    user = auth.build_user({"sub": "u1", "preferred_username": "alice.martin", "name": "Alice Martin",
                            "email": "a@x.io", "roles": list(roles), "tenant": tenant, "department": "Finance",
                            "account_status": status})
    with client.session_transaction() as s:
        s["user"] = user
        s["csrf"] = "csrf-ok"
        s["tokens"] = {"access_token": access_token(roles, tenant), "refresh_token": refresh,
                       "id_token": "id.tok.en", "expires_at": int(time.time()) + expires_in}
        s["login_at"] = int(time.time())


# ------------------------------------------------------------------ public / sécurité
def test_healthz_and_login_page_lists_partners(client):
    assert client.get("/healthz").json == {"status": "ok"}
    html = client.get("/").get_data(as_text=True)
    assert "Employé Fabric" in html and "ACME Corp (OIDC)" in html and "Globex Inc (SAML 2.0)" in html


def test_protected_pages_redirect_when_anonymous(client):
    for path in ("/dashboard", "/profile", "/projects", "/finance", "/audit", "/access"):
        r = client.get(path)
        assert r.status_code == 302 and r.headers["Location"].endswith("/"), path


def test_unknown_idp_hint_is_rejected(client):
    assert client.get("/login?idp=evil-idp").status_code == 400


def test_post_without_csrf_is_rejected(client):
    sign_in(client)
    assert client.post("/logout").status_code == 400
    assert client.post("/projects", data={"name": "x"}).status_code == 400


def test_security_headers_and_no_inline_style_anywhere(client):
    sign_in(client, roles=("finance-user", "it-admin"))
    pages = ["/", "/dashboard", "/profile", "/projects", "/finance", "/audit", "/access"]
    for path in pages:
        r = client.get(path)
        csp = r.headers["Content-Security-Policy"]
        assert "unsafe-inline" not in csp and "default-src 'self'" in csp
        assert r.headers["X-Frame-Options"] == "DENY" and r.headers["X-Content-Type-Options"] == "nosniff"
        assert 'style="' not in r.get_data(as_text=True), f"style inline dans {path} (bloqué par la CSP)"


# ------------------------------------------------------------------ identité
def test_build_user_hides_technical_roles_and_labels_origin():
    u = auth.build_user({"sub": "s", "preferred_username": "alice.acme", "roles": [
        "tenant-admin", "offline_access", "default-roles-workforce"], "tenant": "ACME"})
    assert u["roles"] == ["tenant-admin"] and u["tenant"] == "acme" and "ACME" in u["origin"]
    assert u["status"] == "active"
    assert "annuaire interne" in auth.build_user({"sub": "s", "tenant": "fabric"})["origin"]


def test_callback_creates_session_and_applies_next(client, monkeypatch):
    claims = {"sub": "u1", "preferred_username": "bob.durand", "name": "Bob", "roles": ["it-admin"], "tenant": "fabric"}
    monkeypatch.setattr(auth.oauth.keycloak, "authorize_access_token", lambda: {
        "userinfo": claims, "access_token": access_token(["it-admin"]), "refresh_token": "r", "id_token": "i", "expires_in": 300})
    with client.session_transaction() as s:
        s["next"] = "/projects"
        s["anonymous-leftover"] = "doit disparaître"  # anti fixation : la session est recréée
    r = client.get("/auth/callback?code=x&state=y")
    assert r.status_code == 302 and r.headers["Location"].endswith("/projects")
    with client.session_transaction() as s:
        assert s["user"]["username"] == "bob.durand" and "anonymous-leftover" not in s


def test_callback_refuses_suspended_account(client, monkeypatch):
    claims = {"sub": "u1", "preferred_username": "old.intern", "account_status": "suspended", "tenant": "fabric"}
    monkeypatch.setattr(auth.oauth.keycloak, "authorize_access_token", lambda: {
        "userinfo": claims, "access_token": access_token(), "expires_in": 300})
    r = client.get("/auth/callback?code=x&state=y", follow_redirects=True)
    assert "suspended" in r.get_data(as_text=True)
    with client.session_transaction() as s:
        assert "user" not in s


def test_logout_ends_keycloak_session_with_hint(client, monkeypatch):
    sign_in(client)
    monkeypatch.setattr(auth.oauth.keycloak, "load_server_metadata", lambda: {
        "end_session_endpoint": "http://localhost:8080/realms/workforce/protocol/openid-connect/logout"})
    r = client.post("/logout", data={"csrf_token": "csrf-ok"})
    loc = r.headers["Location"]
    assert r.status_code == 302 and loc.startswith("http://localhost:8080/realms/workforce/protocol/openid-connect/logout?")
    assert "id_token_hint=id.tok.en" in loc and "post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A3000%2F" in loc
    with client.session_transaction() as s:
        assert "user" not in s and "tokens" not in s


# ------------------------------------------------------------------ sessions et jetons
def test_expired_session_without_refresh_token_requires_login(client):
    sign_in(client, expires_in=-10, refresh=None)
    r = client.get("/dashboard")
    assert r.status_code == 302 and r.headers["Location"].endswith("/")


def test_expiring_token_is_refreshed_transparently(client, monkeypatch):
    sign_in(client, expires_in=5)  # sous le seuil de renouvellement (30 s)
    monkeypatch.setattr(auth.oauth.keycloak, "fetch_access_token", lambda **kw: {
        "access_token": "NEW-TOKEN", "expires_in": 300, "refresh_token": "r2"})
    assert client.get("/dashboard").status_code == 200
    with client.session_transaction() as s:
        assert s["tokens"]["access_token"] == "NEW-TOKEN" and s["tokens"]["id_token"] == "id.tok.en"


def test_api_401_triggers_one_refresh_and_retry(client, app, monkeypatch):
    sign_in(client)
    app.api.routes[("GET", "/api/v1/announcements")] = [ApiResult(401, {"title": "token_expired"}), NEWS]
    monkeypatch.setattr(auth.oauth.keycloak, "fetch_access_token", lambda **kw: {"access_token": "RETRY", "expires_in": 300})
    assert client.get("/dashboard").status_code == 200
    ann = [c for c in app.api.calls if c[1] == "/api/v1/announcements"]
    assert len(ann) == 2 and ann[1][2] == "RETRY"


# ------------------------------------------------------------------ rôles
def test_dashboard_renders_identity_and_api_data(client):
    sign_in(client, roles=("employees", "managers"))
    html = client.get("/dashboard").get_data(as_text=True)
    assert "Alice Martin" in html and "Annonce" in html and "Manager" in html


def test_finance_requires_role_then_api_decides(client, app):
    sign_in(client, roles=("employees",))
    assert client.get("/finance").status_code == 403
    sign_in(client, roles=("finance-user",))
    html = client.get("/finance").get_data(as_text=True)
    assert "FAC-1" in html and "100,00" in html
    # rôle présent mais refus de l'API (ex. tenant partenaire) : message de l'API, pas de données
    app.api.routes[("GET", "/api/v1/finance/invoices")] = ApiResult(403, {"detail": "Ressource réservée aux employés du tenant interne."})
    r = client.get("/finance")
    assert r.status_code == 403 and "tenant interne" in r.get_data(as_text=True)


def test_audit_is_for_admins_only(client):
    sign_in(client, roles=("finance-user",))
    assert client.get("/audit").status_code == 403
    sign_in(client, roles=("iam-admin",))
    assert client.get("/audit").status_code == 200


def test_create_project_forwards_form_with_user_token(client, app):
    sign_in(client, roles=("tenant-admin",), tenant="acme")
    app.api.routes[("POST", "/api/v1/projects")] = ApiResult(201, {"id": 9})
    r = client.post("/projects", data={"csrf_token": "csrf-ok", "name": "Nouveau chantier", "status": "active"})
    assert r.status_code == 302
    call = [c for c in app.api.calls if c[0] == "POST"][0]
    assert call[3]["json"] == {"name": "Nouveau chantier", "status": "active"} and call[2].count(".") == 2


def test_api_unreachable_is_reported_not_crashing(client, app):
    sign_in(client)
    app.api.routes = {}
    app.api.call = lambda *a, **k: ApiResult(0)
    assert client.get("/dashboard").status_code == 200
    assert "API injoignable" in client.get("/projects").get_data(as_text=True)


def test_access_matrix_shows_real_api_decisions(client, app):
    sign_in(client)
    app.api.routes[("GET", "/api/v1/finance/invoices")] = ApiResult(403, {"detail": "Rôle requis : finance-user"})
    html = re.sub(r"\s+", " ", client.get("/access").get_data(as_text=True))
    assert "Rôle requis : finance-user" in html
