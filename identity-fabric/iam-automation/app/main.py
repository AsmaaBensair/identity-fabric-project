"""Point d'entrée :  python -m app.main  <serve|scan|report|lifecycle|request|setup-kibana>"""
import argparse
import json
import sys
import threading
import time
import traceback

from . import config as C
from . import emit
from .dashboard import create_app
from .engine import Engine
from .report import build_report


def _wait_ready(engine, tries=60):
    for i in range(tries):
        try:
            engine.kcs[C.WORKFORCE_REALM]._token()
            engine.ldap._conn().unbind()
            return True
        except Exception as exc:
            print(f"[init] en attente de Keycloak/LDAP ({i+1}/{tries}) : {exc}", flush=True)
            time.sleep(5)
    return False


def _background(engine):
    ready = _wait_ready(engine)
    if ready:
        emit.setup_kibana()
        try:  # première synchro RH (joiners/movers/leavers) au démarrage
            res = engine.lifecycle.hr_sync(C.HR_FEED, actor="hr-sync")
            emit.audit("hr_sync", **{k: v for k, v in res.items()})
        except Exception:
            traceback.print_exc()
    last_report = 0.0
    while True:
        try:
            engine.scan()
            engine.lifecycle.purge_expired()
            if time.time() - last_report > C.REPORT_INTERVAL_HOURS * 3600:
                p = C.REPORT_DIR / f"iam-audit-{time.strftime('%Y%m%d-%H%M')}.pdf"
                build_report(engine.store, engine.kpis(), p, engine.policy)
                emit.audit("report", path=str(p))
                last_report = time.time()
        except Exception:
            traceback.print_exc()
        time.sleep(C.SCAN_INTERVAL)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="iam-automation")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve")
    p = sub.add_parser("scan")
    p.add_argument("--no-remediate", action="store_true")
    r = sub.add_parser("report")
    r.add_argument("-o", "--output", default=str(C.REPORT_DIR / "iam-audit.pdf"))
    sub.add_parser("setup-kibana")

    lc = sub.add_parser("lifecycle")
    lsub = lc.add_subparsers(dest="action", required=True)
    c = lsub.add_parser("create")
    for a in ("uid", "first_name", "last_name", "mail", "department"):
        c.add_argument(a)
    c.add_argument("--tenant", default="fabric")
    c.add_argument("--roles", default="")
    m = lsub.add_parser("modify")
    m.add_argument("uid")
    for a in ("department", "mail", "first_name", "last_name", "tenant"):
        m.add_argument(f"--{a.replace('_', '-')}", dest=a)
    s = lsub.add_parser("suspend")
    s.add_argument("uid")
    s.add_argument("--reason", default="manual")
    s.add_argument("--strip-access", action="store_true")
    lsub.add_parser("reactivate").add_argument("uid")
    d = lsub.add_parser("delete")
    d.add_argument("uid")
    d.add_argument("--force", action="store_true")
    lsub.add_parser("hr-sync")
    lsub.add_parser("purge")
    g = lsub.add_parser("grant")
    g.add_argument("uid")
    g.add_argument("role")

    rq = sub.add_parser("request")
    rq.add_argument("uid")
    rq.add_argument("role")
    rq.add_argument("--requester", default="cli")
    rq.add_argument("--approve", metavar="APPROVER", help="approuve immédiatement la demande (si pending)")

    a = ap.parse_args(argv)
    engine = Engine()

    if a.cmd == "serve":
        threading.Thread(target=_background, args=(engine,), daemon=True).start()
        create_app(engine).run(host="0.0.0.0", port=8000, threaded=True)
    elif a.cmd == "scan":
        print(json.dumps(engine.scan(auto_remediate=not a.no_remediate), indent=2, default=str))
    elif a.cmd == "report":
        print(build_report(engine.store, engine.kpis(), a.output, engine.policy))
    elif a.cmd == "setup-kibana":
        emit.setup_kibana()
    elif a.cmd == "request":
        res = engine.lifecycle.request_access(a.uid, a.role, a.requester)
        if a.approve and res["status"] == "pending":
            res = engine.lifecycle.decide(res["id"], "approve", a.approve)
        print(json.dumps(res, indent=2, default=str))
    elif a.cmd == "lifecycle":
        L = engine.lifecycle
        if a.action == "create":
            out = L.create(a.uid, a.first_name, a.last_name, a.mail, a.department, a.tenant, [x for x in a.roles.split(",") if x], "cli")
        elif a.action == "modify":
            out = L.modify(a.uid, "cli", a.department, a.mail, a.first_name, a.last_name, a.tenant)
        elif a.action == "suspend":
            out = L.suspend(a.uid, a.reason, "cli", a.strip_access)
        elif a.action == "reactivate":
            out = L.reactivate(a.uid, "cli")
        elif a.action == "delete":
            out = L.delete(a.uid, "cli", a.force)
        elif a.action == "hr-sync":
            out = L.hr_sync(C.HR_FEED, "cli")
        elif a.action == "purge":
            out = L.purge_expired("cli")
        elif a.action == "grant":
            out = L.grant_role(a.uid, a.role, "cli")
        print(json.dumps(out, indent=2, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
