"""Endpoints de l'API métier. Tout ce qui est sous /api/v1 exige un jeton Bearer valide."""
import time

from flask import Blueprint, current_app, g, jsonify, request

from . import db
from .security import authorize

bp = Blueprint("api", __name__)

PROJECT_STATUSES = {"planned", "active", "done"}
ADMIN_ROLES = ("it-admin", "iam-admin")


def _rows(cur):
    return [dict(r) for r in cur.fetchall()]


@bp.get("/")
def index():
    """Page d'accueil publique (Home URL du client Keycloak)."""
    return jsonify(
        service="portal-api", description="API métier Identity Fabric (bearer-only, protégée par Keycloak)",
        version="1.0", issuer=current_app.config["OIDC_ISSUER"], audience=current_app.config["API_AUDIENCE"],
        endpoints={
            "GET /healthz": "public",
            "GET /api/v1/me": "tout compte authentifié",
            "GET /api/v1/announcements": "tout compte authentifié",
            "GET /api/v1/projects": "authentifié, filtré par tenant",
            "POST /api/v1/projects": "tenant-admin, managers, it-admin",
            "GET /api/v1/finance/invoices": "finance-user (tenant interne)",
            "GET /api/v1/admin/access-log": "it-admin ou iam-admin",
        })


@bp.get("/healthz")
def healthz():
    return jsonify(status="ok")


@bp.get("/api/v1/me")
@authorize()
def me():
    return jsonify(g.principal.public())


@bp.get("/api/v1/announcements")
@authorize()
def announcements():
    con = db.connect(current_app.config["DB_PATH"])
    rows = _rows(con.execute("SELECT * FROM announcements ORDER BY published_at DESC"))
    con.close()
    return jsonify(items=rows)


def _can_see_all_tenants(p):
    """Seuls les managers et administrateurs du tenant interne voient tous les tenants."""
    return p.is_internal and p.has_any("managers", *ADMIN_ROLES)


@bp.get("/api/v1/projects")
@authorize()
def list_projects():
    p = g.principal
    con = db.connect(current_app.config["DB_PATH"])
    if _can_see_all_tenants(p):
        rows = _rows(con.execute("SELECT * FROM projects ORDER BY tenant, created_at DESC"))
        scope = "all-tenants"
    else:
        rows = _rows(con.execute("SELECT * FROM projects WHERE tenant=? ORDER BY created_at DESC", (p.tenant,)))
        scope = p.tenant
    con.close()
    return jsonify(scope=scope, items=rows)


@bp.post("/api/v1/projects")
@authorize(roles=("tenant-admin", "managers", *ADMIN_ROLES))
def create_project():
    p = g.principal
    data = request.get_json(silent=True) or {}
    name = (data.get("name") or "").strip()
    status = data.get("status", "planned")
    if not (3 <= len(name) <= 80):
        return jsonify(type="urn:fabric:error:validation", title="validation", status=422,
                       detail="Le nom doit contenir de 3 à 80 caractères."), 422
    if status not in PROJECT_STATUSES:
        return jsonify(type="urn:fabric:error:validation", title="validation", status=422,
                       detail="Statut invalide."), 422
    tenant = p.tenant  # isolation : on ne crée jamais dans le tenant d'un autre
    con = db.connect(current_app.config["DB_PATH"])
    with con:
        cur = con.execute("INSERT INTO projects(tenant,name,status,owner,created_at) VALUES(?,?,?,?,?)",
                          (tenant, name, status, p.username, time.time()))
    row = dict(con.execute("SELECT * FROM projects WHERE id=?", (cur.lastrowid,)).fetchone())
    con.close()
    resp = jsonify(row)
    resp.status_code = 201
    return resp


@bp.get("/api/v1/finance/invoices")
@authorize(roles=("finance-user",), internal_only=True)
def invoices():
    con = db.connect(current_app.config["DB_PATH"])
    rows = _rows(con.execute("SELECT * FROM invoices ORDER BY reference DESC"))
    con.close()
    return jsonify(items=rows, total=round(sum(r["amount"] for r in rows), 2))


@bp.get("/api/v1/admin/access-log")
@authorize(roles=ADMIN_ROLES, internal_only=True)
def access_log():
    limit = min(max(request.args.get("limit", 50, type=int), 1), 200)
    con = db.connect(current_app.config["DB_PATH"])
    rows = _rows(con.execute("SELECT * FROM access_log ORDER BY id DESC LIMIT ?", (limit,)))
    summary = _rows(con.execute("SELECT decision, COUNT(*) AS n FROM access_log GROUP BY decision"))
    con.close()
    return jsonify(items=rows, summary={r["decision"]: r["n"] for r in summary})
