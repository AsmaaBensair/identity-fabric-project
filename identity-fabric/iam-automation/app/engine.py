"""Orchestrateur : scan complet (inventaire + détecteurs + remédiation automatique)."""
import threading
import time

from . import config as C
from . import detectors as D
from . import emit
from .kc import KC
from .ldapc import LDAP
from .lifecycle import Lifecycle
from .remediation import Remediator
from .store import Store


class Engine:
    def __init__(self, store=None, kcs=None, ldap=None, policy=None, mode=None):
        C.DATA_DIR.mkdir(parents=True, exist_ok=True)
        C.REPORT_DIR.mkdir(parents=True, exist_ok=True)
        self.policy = policy or C.load_policy()
        self.store = store or Store(C.DATA_DIR / "iam.db")
        self.kcs = kcs or {r: KC(C.KC_URL, r, C.CLIENT_ID, C.CLIENT_SECRET) for r in C.KC_REALMS}
        self.ldap = ldap or LDAP()
        self.mode = mode or C.REMEDIATION_MODE
        self.lifecycle = Lifecycle(self.store, self.ldap, self.kcs[C.WORKFORCE_REALM], self.policy)
        self.remediator = Remediator(self.store, self.kcs, self.ldap, self.lifecycle, self.policy, self.mode)
        self._scan_lock = threading.Lock()

    # ------------------------------------------------------------------ scan
    def scan(self, auto_remediate=True):
        if not self._scan_lock.acquire(blocking=False):
            return {"skipped": "scan déjà en cours"}
        t0 = time.time()
        try:
            return self._scan(auto_remediate, t0)
        finally:
            self._scan_lock.release()

    def _scan(self, auto, t0):
        priv = set(self.policy["privileged_roles"])
        found, errors, inventory = [], [], {}
        ran = {"DORMANT_ACCOUNT", "PRIVILEGE_ESCALATION", "MFA_MISSING_PRIVILEGED", "SOD_VIOLATION", "BRUTE_FORCE", "PASSWORD_SPRAY"}
        total_users, failed = 0, False

        for realm, kc in self.kcs.items():
            try:
                users = kc.users()
                roles = {u["id"]: {r["name"] for r in kc.user_roles(u["id"])} for u in users}
            except Exception as exc:
                errors.append(f"{realm}: inventaire impossible ({exc})")
                failed = True
                continue
            total_users += len(users)
            inventory[realm] = {
                "users": len(users),
                "enabled": sum(1 for u in users if u.get("enabled", True)),
                "disabled": sum(1 for u in users if not u.get("enabled", True)),
                "privileged": [{"user": u["username"], "roles": sorted(priv & roles[u["id"]])}
                               for u in users if priv & roles[u["id"]]],
                "mfa_enrolled": None,
            }
            steps = [
                ("dormant", lambda: D.dormant_accounts(kc, realm, users, self.policy, roles)),
                ("escalation", lambda: D.privilege_escalation(kc, realm, users, self.policy, roles)),
                ("mfa", lambda: D.mfa_missing(kc, realm, users, self.policy, roles)),
                ("sod", lambda: D.sod_violations(realm, users, self.policy, roles)),
                ("bruteforce", lambda: D.bruteforce(kc, realm, self.policy)),
            ]
            if realm == C.WORKFORCE_REALM:
                steps.append(("leaver", lambda: D.leaver_and_orphans(realm, users, self.ldap)))
                ran |= {"LEAVER_STILL_ACTIVE", "ORPHAN_ACCOUNT"}
            for name, fn in steps:
                try:
                    found += fn()
                except Exception as exc:
                    errors.append(f"{realm}/{name}: {exc}")
                    failed = True

        new_ids, seen = [], set()
        for f in found:
            seen.add(f["fingerprint"])
            fid, is_new = self.store.upsert_finding(f)
            if is_new:
                new_ids.append((fid, f))
                emit.audit("finding", finding_id=fid, finding_type=f["type"], finding_severity=f["severity"],
                           realm=f["realm"], subject=f["subject"], title=f["title"])
                emit.index_doc("iam-findings", {"@timestamp": emit._now().isoformat(), "id": fid, **{k: f[k] for k in ("type", "severity", "realm", "subject", "title")}})
        resolved = 0 if failed else self.store.resolve_missing(seen, ran)

        remediated = []
        if auto:
            for fid, f in new_ids:
                remediated.append(self.remediator.apply(fid, f))

        summary = {"realms": inventory, "new_findings": len(new_ids), "resolved": resolved,
                   "remediations": len(remediated), "errors": errors, "mode": self.mode}
        self.store.add_scan(time.time() - t0, total_users, len(found), summary)
        emit.audit("scan", users=total_users, findings=len(found), new=len(new_ids), resolved=resolved, errors=errors)
        return summary

    # ------------------------------------------------------------------ KPIs pour le dashboard
    def kpis(self):
        now = time.time()
        open_f = self.store.findings("open,pending_manual")
        all_f = self.store.findings(limit=2000)
        sev = {s: 0 for s in ("critical", "high", "medium", "low")}
        for f in open_f:
            sev[f["severity"]] = sev.get(f["severity"], 0) + 1
        by_type = {}
        for f in open_f:
            by_type[f["type"]] = by_type.get(f["type"], 0) + 1
        rem = self.store.remediations(1000)
        fixed = [f for f in all_f if f["status"] in ("remediated", "resolved") and f.get("resolved_at")]
        mttr = (sum(f["resolved_at"] - f["first_seen"] for f in fixed) / len(fixed)) if fixed else None
        last = self.store.last_scan()
        realms = (last or {}).get("summary", {}).get("realms", {})
        return {
            "last_scan": last["ts"] if last else None,
            "mode": self.mode,
            "identities": sum(r["users"] for r in realms.values()),
            "disabled": sum(r["disabled"] for r in realms.values()),
            "privileged": sum(len(r["privileged"]) for r in realms.values()),
            "open_by_severity": sev,
            "open_by_type": by_type,
            "open_total": len(open_f),
            "remediations_24h": sum(1 for r in rem if r["ok"] and r["ts"] > now - 86400),
            "mttr_seconds": mttr,
            "lifecycle_24h": len(self.store.lifecycle(1000, since=now - 86400)),
            "errors": (last or {}).get("summary", {}).get("errors", []),
        }
