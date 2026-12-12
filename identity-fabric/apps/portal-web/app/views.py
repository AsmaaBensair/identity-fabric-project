"""Pages du portail."""
import time

import requests
from authlib.integrations.base_client.errors import OAuthError
from flask import (Blueprint, abort, current_app, flash, redirect, render_template, request, session, url_for)

from . import auth
from .auth import current_user, login_required, oauth, roles_required

bp = Blueprint("web", __name__)

ROLE_INFO = {
    "employees": ("Employé", "Compte du personnel Fabric."),
    "managers": ("Manager", "Voit les projets de tous les tenants et peut en créer."),
    "finance-user": ("Finance", "Accède aux factures (tenant interne uniquement)."),
    "it-ops": ("IT Ops", "Exploitation des systèmes."),
    "it-admin": ("Admin IT", "Administration technique, journal d'accès de l'API."),
    "iam-admin": ("Admin IAM", "Administration des identités, journal d'accès de l'API."),
    "tenant-admin": ("Admin de tenant", "Administrateur de son entreprise partenaire (ACME ou Globex)."),
    "tenant-user": ("Utilisateur de tenant", "Utilisateur d'une entreprise partenaire."),
}
ADMIN_ROLES = {"it-admin", "iam-admin"}
CREATE_ROLES = {"tenant-admin", "managers", "it-admin", "iam-admin"}

ACCESS_MATRIX = [  # (libellé, méthode, chemin, règle affichée)
    ("Annonces", "GET", "/api/v1/announcements", "Tout compte authentifié"),
    ("Mes projets", "GET", "/api/v1/projects", "Authentifié, filtré par tenant"),
    ("Factures", "GET", "/api/v1/finance/invoices", "Rôle finance-user + tenant interne"),
    ("Journal d'accès de l'API", "GET", "/api/v1/admin/access-log", "Rôle it-admin ou iam-admin + tenant interne"),
]


def api(method, path, **kw):
    """Appel de l'API avec le jeton de la session ; un refresh est tenté une fois si le jeton est refusé."""
    token = session["tokens"]["access_token"]
    res = current_app.api.call(method, path, token, **kw)
    if res.status == 401 and auth.refresh_if_needed(force=True):
        res = current_app.api.call(method, path, session["tokens"]["access_token"], **kw)
    return res


@bp.app_context_processor
def inject():
    user = current_user()
    return {"user": user, "role_info": ROLE_INFO,
            "is_admin": bool(user and ADMIN_ROLES & set(user["roles"])),
            "is_finance": bool(user and "finance-user" in user["roles"]),
            "can_create": bool(user and CREATE_ROLES & set(user["roles"])),
            "initials": "".join(p[0] for p in (user["name"] or user["username"]).split()[:2]).upper() if user else ""}


# ------------------------------------------------------------------ connexion
@bp.get("/")
def index():
    if current_user():
        return redirect(url_for("web.dashboard"))
    return render_template("login.html", idps=current_app.config["IDP_HINTS"])


@bp.get("/login")
def login():
    params = {}
    idp = request.args.get("idp")
    if idp:
        if idp not in current_app.config["IDP_HINTS"]:
            abort(400)
        params["kc_idp_hint"] = idp  # saute l'écran de choix et va directement chez le partenaire
    nxt = request.args.get("next", "")
    if nxt.startswith("/") and not nxt.startswith("//"):
        session["next"] = nxt
    redirect_uri = current_app.config["PORTAL_PUBLIC_URL"] + url_for("web.callback")
    try:
        return oauth.keycloak.authorize_redirect(redirect_uri, **params)
    except requests.RequestException:
        return render_template("error.html", code=503, title="Hub d'identité injoignable",
                               message="Keycloak ne répond pas. Vérifiez que le service est démarré."), 503


@bp.get("/auth/callback")
def callback():
    try:
        token = oauth.keycloak.authorize_access_token()
    except OAuthError as exc:
        current_app.logger.warning("échec de connexion OIDC : %s", exc)
        flash("Connexion annulée ou refusée par le fournisseur d'identité.", "warn")
        return redirect(url_for("web.index"))
    except requests.RequestException:
        return render_template("error.html", code=503, title="Hub d'identité injoignable",
                               message="Keycloak ne répond pas."), 503
    claims = token.get("userinfo") or {}
    user = auth.build_user(claims)
    if user["status"] in {"suspended", "terminated", "disabled"}:
        flash(f"Compte {user['status']} : connexion impossible.", "error")
        return redirect(url_for("web.index"))
    nxt = session.pop("next", None) or url_for("web.dashboard")
    session.clear()  # nouvelle session après authentification (anti fixation)
    session["user"] = user
    session["login_at"] = int(time.time())
    auth.store_tokens(token)
    current_app.logger.info("connexion : %s (tenant=%s, rôles=%s)", user["username"], user["tenant"], user["roles"])
    return redirect(nxt)


@bp.post("/logout")
def logout():
    id_token = (session.get("tokens") or {}).get("id_token")
    session.clear()
    try:
        return redirect(auth.logout_url(id_token))
    except Exception:
        return redirect(url_for("web.index"))


@bp.get("/healthz")
def healthz():
    return {"status": "ok"}


# ------------------------------------------------------------------ pages
@bp.get("/dashboard")
@login_required
def dashboard():
    news = api("GET", "/api/v1/announcements")
    projects = api("GET", "/api/v1/projects")
    tokens = session["tokens"]
    return render_template(
        "dashboard.html", news=news.data["items"] if news.ok else [], news_error=None if news.ok else news.reason,
        projects=projects.data if projects.ok else {"items": [], "scope": "–"},
        expires_in=max(0, int(tokens["expires_at"] - time.time())), login_at=session.get("login_at"))


@bp.get("/profile")
@login_required
def profile():
    claims = auth.decoded_access_claims()
    shown = {k: claims[k] for k in ("iss", "aud", "sub", "preferred_username", "email", "roles", "tenant",
                                    "department", "account_status", "azp", "sid", "iat", "exp") if k in claims}
    return render_template("profile.html", claims=shown, expires_at=session["tokens"]["expires_at"],
                           login_at=session.get("login_at"))


@bp.route("/projects", methods=["GET", "POST"])
@login_required
def projects():
    if request.method == "POST":
        res = api("POST", "/api/v1/projects", json={"name": request.form.get("name", ""),
                                                    "status": request.form.get("status", "planned")})
        flash("Projet créé." if res.ok else f"Création refusée : {res.reason}", "ok" if res.ok else "error")
        return redirect(url_for("web.projects"))
    res = api("GET", "/api/v1/projects")
    return render_template("projects.html", data=res.data if res.ok else {"items": [], "scope": "–"},
                           error=None if res.ok else res.reason)


@bp.get("/finance")
@login_required
@roles_required("finance-user")
def finance():
    res = api("GET", "/api/v1/finance/invoices")
    if res.status == 403:  # ex. rôle présent mais tenant partenaire : refus de l'API
        return render_template("error.html", code=403, title="Accès refusé par l'API",
                               message=res.reason), 403
    return render_template("finance.html", data=res.data if res.ok else {"items": [], "total": 0},
                           error=None if res.ok else res.reason)


@bp.get("/audit")
@login_required
@roles_required("it-admin", "iam-admin")
def audit():
    res = api("GET", "/api/v1/admin/access-log", params={"limit": 60})
    if res.status == 403:
        return render_template("error.html", code=403, title="Accès refusé par l'API", message=res.reason), 403
    return render_template("audit.html", data=res.data if res.ok else {"items": [], "summary": {}},
                           error=None if res.ok else res.reason)


@bp.get("/access")
@login_required
def access():
    rows = []
    for label, method, path, rule in ACCESS_MATRIX:
        res = api(method, path)
        rows.append({"label": label, "path": path, "rule": rule, "status": res.status, "ok": res.ok,
                     "reason": "" if res.ok else res.reason})
    return render_template("access.html", rows=rows)
