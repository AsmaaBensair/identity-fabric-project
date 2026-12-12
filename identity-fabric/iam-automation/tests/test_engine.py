"""Test de bout en bout du moteur avec un Keycloak et un LDAP simulés (sans Docker).
Exécution :  cd iam-automation && python -m pytest -q   (ou)  python tests/test_engine.py
"""
import os
import pathlib
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp())
os.environ.setdefault("REPORT_DIR", tempfile.mkdtemp())
os.environ["ES_URL"] = ""
os.environ["SMTP_HOST"] = ""
os.environ["KIBANA_URL"] = ""

from app import config as C  # noqa: E402
from app.engine import Engine  # noqa: E402
from app.report import build_report  # noqa: E402
from app.dashboard import create_app  # noqa: E402

DAY = 86_400_000


class FakeLDAP:
    def __init__(self):
        self.users = {
            "alice.martin": dict(mail="a@x", givenName="Alice", sn="Martin", department="Finance", tenant="fabric", status="active"),
            "bob.durand": dict(mail="b@x", givenName="Bob", sn="Durand", department="IT", tenant="fabric", status="active"),
            "eve.rossi": dict(mail="e@x", givenName="Eve", sn="Rossi", department="IT", tenant="fabric", status="active"),
            "gone.leaver": dict(mail="g@x", givenName="Gone", sn="Leaver", department="HR", tenant="fabric", status="suspended"),
        }
        self.groups = {"employees": {"alice.martin", "bob.durand", "eve.rossi"}, "finance-user": {"alice.martin"},
                       "it-ops": {"bob.durand", "eve.rossi"}, "it-admin": {"bob.durand", "eve.rossi"}, "iam-admin": set()}

    def get_user(self, uid):
        u = self.users.get(uid)
        return dict(u, uid=uid, dn=f"uid={uid}", cn=uid) if u else None

    def list_users(self):
        return [dict(uid=k, status=v["status"], department=v["department"], mail=v["mail"]) for k, v in self.users.items()]

    def groups_of(self, uid):
        return sorted(g for g, m in self.groups.items() if uid in m)

    def add_user(self, uid, first, last, mail, department, tenant, password, status="active"):
        self.users[uid] = dict(mail=mail, givenName=first, sn=last, department=department, tenant=tenant, status=status)

    def modify_user(self, uid, **a):
        m = {"employeeType": "status", "departmentNumber": "department", "mail": "mail", "givenName": "givenName", "sn": "sn", "businessCategory": "tenant"}
        for k, v in a.items():
            if k in m:
                self.users[uid][m[k]] = v

    def delete_user(self, uid):
        for g in self.groups.values():
            g.discard(uid)
        self.users.pop(uid, None)

    def add_to_group(self, uid, cn):
        g = self.groups.setdefault(cn, set())
        if uid in g:
            return False
        g.add(uid)
        return True

    def remove_from_group(self, uid, cn):
        g = self.groups.get(cn, set())
        if uid not in g:
            return False
        g.discard(uid)
        return True


class FakeKC:
    def __init__(self, realm, ldap=None):
        self.realm, self.ldap, self._u, self._n = realm, ldap, {}, 0
        self.logins, self.errors, self.admin_ev, self.otp = {}, [], [], set()
        self.logged_out = []

    def add(self, name, created_days_ago=1, federated=False, enabled=True, direct_roles=()):
        self._n += 1
        uid = f"id{self._n}"
        self._u[uid] = {"id": uid, "username": name, "enabled": enabled, "attributes": {}, "requiredActions": [],
                        "createdTimestamp": int(time.time() * 1000) - created_days_ago * DAY, "roles": set(direct_roles)}
        if federated:
            self._u[uid]["federationLink"] = "ldap"
        return uid

    def users(self):
        return [{k: v for k, v in u.items() if k != "roles"} for u in self._u.values()]

    def user_roles(self, uid):
        u = self._u[uid]
        roles = set(u["roles"])
        if self.ldap and u.get("federationLink"):
            roles |= set(self.ldap.groups_of(u["username"]))
        return [{"name": r} for r in roles]

    def user_direct_roles(self, uid):
        return [{"name": r} for r in self._u[uid]["roles"]]

    def remove_role(self, uid, name):
        self._u[uid]["roles"].discard(name)

    def add_role(self, uid, name):
        self._u[uid]["roles"].add(name)

    def user_by_username(self, name):
        return next(({k: v for k, v in u.items() if k != "roles"} for u in self._u.values() if u["username"] == name), None)

    def get_user(self, uid):
        return self._u[uid]

    def update_user(self, uid, ch):
        ch = dict(ch)
        self._u[uid]["attributes"].update(ch.pop("attributes", {}) or {})
        self._u[uid].update(ch)

    def create_user(self, rep):
        uid = self.add(rep["username"])
        self._u[uid].update({k: v for k, v in rep.items() if k != "attributes"})
        return uid

    def delete_user(self, uid):
        self._u.pop(uid, None)

    def logout(self, uid):
        self.logged_out.append(uid)

    def credentials(self, uid):
        return [{"type": "otp"}] if uid in self.otp else [{"type": "password"}]

    def add_required_action(self, uid, a):
        self._u[uid]["requiredActions"].append(a)

    def events(self, **p):
        if p.get("type") == "LOGIN":
            return [{"userId": u, "time": t, "type": "LOGIN"} for u, t in self.logins.items()]
        return [e for e in self.errors]

    def admin_events(self, **p):
        return self.admin_ev

    def last_login(self, uid):
        return self.logins.get(uid)


def build():
    ldap = FakeLDAP()
    wf, cu = FakeKC("workforce", ldap), FakeKC("customers")
    now = int(time.time() * 1000)
    ids = {n: wf.add(n, 5, federated=True) for n in ("alice.martin", "bob.durand", "eve.rossi", "gone.leaver")}
    for n in ("alice.martin", "bob.durand"):
        wf.logins[ids[n]] = now - 1000
    wf.otp.add(ids["bob.durand"])
    wf.add("legacy.contractor", 220)
    wf.add("breakglass", 400, direct_roles={"iam-admin"})
    wf.add("service-account-iam-automation", 300)
    cu.add("customer1@example.com", 3)
    # brute force : 12 échecs depuis 6.6.6.6 sur un seul compte
    wf.errors = [{"type": "LOGIN_ERROR", "ipAddress": "6.6.6.6", "time": now - 1000 * i, "details": {"username": "bob.durand"}} for i in range(12)]
    wf.admin_ev = [{"time": now - 5000, "resourcePath": f"users/{ids['eve.rossi']}/role-mappings/realm",
                    "authDetails": {"userId": "admin-x", "ipAddress": "10.0.0.9"}}]
    from app.store import Store
    store = Store(pathlib.Path(tempfile.mkdtemp()) / "t.db")
    eng = Engine(store=store, kcs={"workforce": wf, "customers": cu}, ldap=ldap, policy=C.load_policy(), mode="enforce")
    return eng, wf, cu, ldap, ids


def test_end_to_end():
    eng, wf, cu, ldap, ids = build()
    s = eng.scan()
    assert not s["errors"], s["errors"]
    types = {(f["type"], f["subject"]) for f in eng.store.findings(limit=100)}
    assert ("DORMANT_ACCOUNT", "legacy.contractor") in types
    assert ("PRIVILEGE_ESCALATION", "eve.rossi") in types
    assert ("MFA_MISSING_PRIVILEGED", "breakglass") in types
    assert ("LEAVER_STILL_ACTIVE", "gone.leaver") in types
    assert ("BRUTE_FORCE", "6.6.6.6") in types
    assert ("DORMANT_ACCOUNT", "service-account-iam-automation") not in types   # exempt
    assert ("DORMANT_ACCOUNT", "alice.martin") not in types                     # compte récent / actif

    # remédiations automatiques
    assert "eve.rossi" not in ldap.groups["it-admin"], "escalade non révoquée"
    assert ldap.users["legacy.contractor"]["status"] if "legacy.contractor" in ldap.users else True
    legacy = wf.user_by_username("legacy.contractor")
    assert legacy["enabled"] is False, "compte dormant non désactivé"
    assert wf.user_by_username("gone.leaver")["enabled"] is False
    # break-glass : jamais modifié automatiquement
    assert wf.user_by_username("breakglass")["enabled"] is True
    assert "iam-admin" in wf._u[next(i for i, u in wf._u.items() if u["username"] == "breakglass")]["roles"]

    # 2e scan : les corrections sont constatées -> findings résolus, pas de nouvelle remédiation
    n_rem = len(eng.store.remediations())
    eng.scan()
    open_types = {f["type"] for f in eng.store.findings("open")}
    assert "PRIVILEGE_ESCALATION" not in open_types and "DORMANT_ACCOUNT" not in open_types
    assert len(eng.store.remediations()) == n_rem

    # ré-escalade -> nouvelle remédiation
    ldap.groups["it-admin"].add("eve.rossi")
    eng.scan()
    assert "eve.rossi" not in ldap.groups["it-admin"]

    k = eng.kpis()
    assert k["remediations_24h"] >= 3 and k["identities"] == 8


def test_lifecycle_and_workflow():
    eng, wf, cu, ldap, ids = build()
    L = eng.lifecycle
    r = L.create("zoe.new", "Zoe", "New", "zoe@fabric.local", "Finance", "fabric", actor="test")
    assert "finance-user" in ldap.groups_of("zoe.new") and r["temporary_password"]
    L.modify("zoe.new", "test", department="IT")
    g = ldap.groups_of("zoe.new")
    assert "it-ops" in g and "finance-user" not in g
    L.suspend("zoe.new", "test", "test", strip_access=True)
    assert wf.user_by_username("zoe.new")["enabled"] is False and ldap.users["zoe.new"]["status"] == "suspended"
    try:
        L.delete("alice.martin")
        raise AssertionError("suppression sans suspension acceptée")
    except Exception as e:
        assert "suspendu" in str(e)
    L.reactivate("zoe.new")
    assert wf.user_by_username("zoe.new")["enabled"] is True
    L.suspend("zoe.new", "test", "test")
    L.delete("zoe.new", "test")
    assert "zoe.new" not in ldap.users and wf.user_by_username("zoe.new") is None
    assert eng.store.identity("zoe.new")["state"] == "deleted"

    # workflow d'accès : SoD, approbation, séparation des rôles
    assert L.request_access("alice.martin", "it-admin", "alice.martin")["status"] == "rejected_sod"
    req = L.request_access("frank", "it-admin", "frank")  # frank n'existe pas dans LDAP => groups_of vide, pending
    assert req["status"] == "pending"
    try:
        L.decide(req["id"], "approve", "frank")
        raise AssertionError("auto-approbation acceptée")
    except Exception as e:
        assert "séparation" in str(e)
    assert L.request_access("bob.durand", "managers", "bob.durand")["status"] == "approved"

    # dry-run : détecte mais ne modifie pas
    ldap.groups["it-admin"].add("eve.rossi")
    eng2, *_ = build()
    eng2.mode = eng2.remediator.mode = "dry-run"
    eng2.scan()
    assert "eve.rossi" in eng2.ldap.groups["it-admin"]


def test_dashboard_and_pdf():
    eng, *_ = build()
    eng.scan()
    app = create_app(eng)
    c = app.test_client()
    assert c.get("/").status_code == 200
    assert c.get("/api/summary").get_json()["open_total"] >= 1
    assert len(c.get("/api/findings").get_json()) >= 4
    rep = c.get("/report.pdf")
    assert rep.status_code == 200 and rep.data[:4] == b"%PDF" and len(rep.data) > 5000
    out = pathlib.Path(tempfile.mkdtemp()) / "r.pdf"
    build_report(eng.store, eng.kpis(), out, eng.policy)
    assert out.stat().st_size > 5000
    print("PDF:", out)


if __name__ == "__main__":
    test_end_to_end()
    test_lifecycle_and_workflow()
    test_dashboard_and_pdf()
    print("OK - tous les tests passent")
