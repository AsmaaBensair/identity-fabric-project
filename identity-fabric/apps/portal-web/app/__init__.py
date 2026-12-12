"""portal-web : portail employés et partenaires (OIDC + PKCE) adossé à Keycloak."""
import hmac
import logging
import secrets
from datetime import datetime

from cachelib.file import FileSystemCache
from flask import Flask, abort, render_template, request, session
from flask_session import Session

from .api import ApiClient
from .auth import init_oauth
from .config import Config


def create_app(overrides=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if overrides:
        app.config.update(overrides)
    logging.basicConfig(level=app.config["LOG_LEVEL"], format="%(asctime)s %(levelname)s %(message)s")

    # Sessions côté serveur : les jetons (plusieurs Ko) ne quittent jamais le serveur.
    app.config.setdefault("SESSION_TYPE", "cachelib")
    if "SESSION_CACHELIB" not in app.config:
        app.config["SESSION_CACHELIB"] = FileSystemCache(app.config["SESSION_DIR"], threshold=2000)
    app.config["SESSION_PERMANENT"] = True
    Session(app)
    init_oauth(app)
    app.api = ApiClient(app.config["API_URL"])

    from .views import bp
    app.register_blueprint(bp)

    # ---- CSRF (formulaires POST) ----
    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    @app.before_request
    def check_csrf():
        if request.method == "POST":
            sent = request.form.get("csrf_token", "")
            if not hmac.compare_digest(sent, session.get("csrf", "")):
                abort(400, "Jeton CSRF invalide.")

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.template_filter("dt")
    def fmt_dt(ts):
        return datetime.fromtimestamp(float(ts)).strftime("%d/%m/%Y %H:%M") if ts else "–"

    @app.template_filter("money")
    def fmt_money(v):
        return f"{v:,.2f}".replace(",", " ").replace(".", ",")

    @app.after_request
    def secure_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'")
        if request.path != "/healthz":
            resp.headers["Cache-Control"] = "no-store"
        return resp

    for code, title, msg in (
            (400, "Requête invalide", "La requête n'a pas pu être traitée."),
            (403, "Accès refusé", "Votre profil ne dispose pas du rôle nécessaire pour cette page."),
            (404, "Page introuvable", "Cette page n'existe pas."),
            (500, "Erreur interne", "Un incident est survenu. Réessayez dans un instant.")):
        app.register_error_handler(
            code, lambda e, c=code, t=title, m=msg: (render_template("error.html", code=c, title=t, message=m), c))

    return app
