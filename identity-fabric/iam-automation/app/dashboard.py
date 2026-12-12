"""Dashboard IAM (Flask) : KPIs, alertes (dormants / escalades / ...), remédiation, cycle de vie, demandes d'accès, rapport PDF."""
import os
import time

from flask import Flask, abort, jsonify, render_template, request, send_file

from . import config as C
from .lifecycle import LifecycleError
from .report import build_report

TOKEN = os.environ.get("DASHBOARD_TOKEN", "")  # optionnel : protège les endpoints POST (header X-Api-Token)


def create_app(engine):
    app = Flask(__name__)

    @app.before_request
    def _auth():
        if TOKEN and request.method == "POST" and request.headers.get("X-Api-Token") != TOKEN:
            abort(401)

    @app.get("/")
    def index():
        return render_template("dashboard.html")

    @app.get("/healthz")
    def health():
        return {"status": "ok"}

    @app.get("/api/summary")
    def summary():
        return jsonify(engine.kpis())

    @app.get("/api/findings")
    def findings():
        return jsonify(engine.store.findings(request.args.get("status")))

    @app.post("/api/findings/<int:fid>/remediate")
    def remediate(fid):
        f = engine.store.finding(fid)
        if not f:
            abort(404)
        return jsonify(engine.remediator.apply(fid, f, force=True))

    @app.get("/api/remediations")
    def remediations():
        return jsonify(engine.store.remediations())

    @app.get("/api/lifecycle")
    def lifecycle():
        return jsonify(engine.store.lifecycle(200))

    @app.post("/api/lifecycle/<action>")
    def lifecycle_action(action):
        b = request.get_json(force=True, silent=True) or {}
        lc, actor = engine.lifecycle, b.get("actor", "dashboard")
        try:
            if action == "create":
                r = lc.create(b["uid"], b["first_name"], b["last_name"], b["mail"], b["department"], b.get("tenant", "fabric"), b.get("roles"), actor)
            elif action == "modify":
                r = lc.modify(b["uid"], actor, b.get("department"), b.get("mail"), b.get("first_name"), b.get("last_name"), b.get("tenant"))
            elif action == "suspend":
                r = lc.suspend(b["uid"], b.get("reason", "manual"), actor, bool(b.get("strip_access")))
            elif action == "reactivate":
                r = lc.reactivate(b["uid"], actor)
            elif action == "delete":
                r = lc.delete(b["uid"], actor, bool(b.get("force")))
            elif action == "hr-sync":
                r = lc.hr_sync(C.HR_FEED, actor)
            else:
                abort(404)
        except (LifecycleError, KeyError) as exc:
            return jsonify({"error": str(exc)}), 400
        return jsonify(r)

    @app.get("/api/requests")
    def requests_list():
        return jsonify(engine.store.requests())

    @app.post("/api/requests")
    def requests_new():
        b = request.get_json(force=True, silent=True) or {}
        try:
            return jsonify(engine.lifecycle.request_access(b["uid"], b["role"], b.get("requester", "dashboard"), b.get("reason", "")))
        except (LifecycleError, KeyError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/requests/<int:rid>/decision")
    def requests_decide(rid):
        b = request.get_json(force=True, silent=True) or {}
        try:
            return jsonify(engine.lifecycle.decide(rid, b["decision"], b.get("approver", "iam-admin")))
        except (LifecycleError, KeyError) as exc:
            return jsonify({"error": str(exc)}), 400

    @app.post("/api/scan")
    def scan():
        return jsonify(engine.scan())

    @app.get("/report.pdf")
    def report():
        path = C.REPORT_DIR / "iam-audit-latest.pdf"
        build_report(engine.store, engine.kpis(), path, engine.policy)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        return send_file(path, mimetype="application/pdf", download_name=f"iam-audit-{stamp}.pdf")

    return app
