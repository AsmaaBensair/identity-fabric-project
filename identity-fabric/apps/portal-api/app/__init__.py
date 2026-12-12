"""portal-api : API métier protégée par Keycloak (bearer-only)."""
import logging

from flask import Flask, jsonify

from . import db
from .config import Config
from .security import TokenValidator


def create_app(overrides=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if overrides:
        app.config.update(overrides)
    logging.basicConfig(level=app.config["LOG_LEVEL"], format="%(message)s")

    db.init_db(app.config["DB_PATH"])
    app.validator = TokenValidator(
        app.config["OIDC_ISSUER"], app.config["OIDC_JWKS_URL"],
        app.config["API_AUDIENCE"], app.config["CLOCK_LEEWAY_SECONDS"])

    from .routes import bp
    app.register_blueprint(bp)

    @app.errorhandler(404)
    def not_found(_):
        return jsonify(type="urn:fabric:error:not_found", title="not_found", status=404), 404

    @app.errorhandler(405)
    def bad_method(_):
        return jsonify(type="urn:fabric:error:method_not_allowed", title="method_not_allowed", status=405), 405

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    return app
