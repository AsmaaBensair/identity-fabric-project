"""Authentification OIDC (Authorization Code + PKCE S256) auprès du hub Keycloak (realm workforce)."""
import functools
import time
from urllib.parse import urlencode

import jwt
from authlib.integrations.flask_client import OAuth
from flask import current_app, flash, redirect, request, session, url_for

oauth = OAuth()

TECHNICAL_ROLES = {"offline_access", "uma_authorization"}
ORIGINS = {  # d'où vient l'identité, déduit du claim « tenant » posé par le hub
    "acme": "Fédérée via ACME Corp (OIDC)",
    "globex": "Fédérée via Globex Inc (SAML 2.0)",
}


def init_oauth(app):
    oauth.init_app(app)
    oauth.register(
        name="keycloak",
        client_id=app.config["OIDC_CLIENT_ID"],
        server_metadata_url=app.config["OIDC_DISCOVERY_URL"],
        client_kwargs={"scope": "openid profile email", "code_challenge_method": "S256",
                       "token_endpoint_auth_method": "none"},  # client public : PKCE remplace le secret
    )


def build_user(claims):
    roles = sorted(r for r in (claims.get("roles") or [])
                   if r not in TECHNICAL_ROLES and not r.startswith("default-roles-"))
    tenant = (claims.get("tenant") or "").lower()
    return {
        "sub": claims["sub"], "username": claims.get("preferred_username", claims["sub"]),
        "name": claims.get("name") or claims.get("preferred_username", ""), "email": claims.get("email", ""),
        "roles": roles, "tenant": tenant, "department": claims.get("department", ""),
        "status": (claims.get("account_status") or "active").lower(),
        "origin": ORIGINS.get(tenant, "Compte Fabric (annuaire interne)"),
    }


def store_tokens(token):
    session["tokens"] = {
        "access_token": token["access_token"], "refresh_token": token.get("refresh_token"),
        "id_token": token.get("id_token"),
        "expires_at": int(token.get("expires_at") or time.time() + int(token.get("expires_in", 300))),
    }


def current_user():
    return session.get("user")


def decoded_access_claims():
    """Contenu du jeton d'accès, décodé pour affichage (la vérification de signature est faite par l'API)."""
    tok = (session.get("tokens") or {}).get("access_token")
    return jwt.decode(tok, options={"verify_signature": False}) if tok else {}


def refresh_if_needed(force=False):
    """Renouvelle le jeton d'accès avec le refresh token. Retourne False si la session n'est plus valide."""
    tokens = session.get("tokens")
    if not tokens:
        return False
    if not force and tokens["expires_at"] - time.time() > current_app.config["TOKEN_REFRESH_LEEWAY"]:
        return True
    if not tokens.get("refresh_token"):
        return False
    try:
        new = oauth.keycloak.fetch_access_token(grant_type="refresh_token", refresh_token=tokens["refresh_token"])
    except Exception as exc:  # refresh expiré/révoqué (compte suspendu, session coupée...)
        current_app.logger.info("refresh refusé : %s", exc)
        return False
    new.setdefault("refresh_token", tokens["refresh_token"])
    new.setdefault("id_token", tokens.get("id_token"))
    store_tokens(new)
    current_app.logger.info("jeton d'accès renouvelé pour %s", (current_user() or {}).get("username"))
    return True


def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*a, **kw):
        if not current_user() or not refresh_if_needed():
            session.clear()
            flash("Votre session a expiré, veuillez vous reconnecter.", "warn")
            session["next"] = request.full_path if request.method == "GET" else url_for("web.dashboard")
            return redirect(url_for("web.index"))
        return fn(*a, **kw)
    return wrapper


def roles_required(*roles):
    """Contrôle d'interface (l'API refait toujours le contrôle réel)."""
    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            user = current_user()
            if not user or not set(roles) & set(user["roles"]):
                from flask import abort
                abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco


def logout_url(id_token):
    meta = oauth.keycloak.load_server_metadata()
    params = {"post_logout_redirect_uri": current_app.config["PORTAL_PUBLIC_URL"] + "/",
              "client_id": current_app.config["OIDC_CLIENT_ID"]}
    if id_token:
        params["id_token_hint"] = id_token
    return meta["end_session_endpoint"] + "?" + urlencode(params)
