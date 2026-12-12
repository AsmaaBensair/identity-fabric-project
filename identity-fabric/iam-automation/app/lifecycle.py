"""Moteur de cycle de vie des identités (Joiner / Mover / Leaver) - provisioning vers LDAP + Keycloak.

États :  ACTIVE -> SUSPENDED -> (ACTIVE | DELETED)
Chaque transition : cible(s) LDAP + Keycloak, trace SQLite + audit (ELK).
Les rôles Keycloak sont dérivés des groupes LDAP (role-ldap-mapper) : modifier un groupe LDAP = modifier le rôle.
"""
import csv
import secrets
import string
import time

from . import emit

ACTIVE, SUSPENDED, DELETED = "active", "suspended", "deleted"


class LifecycleError(Exception):
    pass


def _password(n=16):
    alphabet = string.ascii_letters + string.digits + "!@#$%*-_"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(n))
        if any(c.islower() for c in pw) and any(c.isupper() for c in pw) and sum(c.isdigit() for c in pw) >= 2:
            return pw


class Lifecycle:
    def __init__(self, store, ldap, kc, policy):
        self.store, self.ldap, self.kc, self.policy = store, ldap, kc, policy
        self.lc = policy.get("lifecycle", {})

    # ------------------------------------------------------------------ helpers
    def _birthright(self, department):
        b = self.lc.get("birthright", {})
        return list(b.get(department) or b.get("default", ["employees"]))

    def _log(self, uid, event, actor, **detail):
        self.store.add_lifecycle(uid, event, actor, detail)
        emit.audit("lifecycle", uid=uid, event=event, actor=actor, **detail)

    def _kc_user(self, uid):
        """Récupère (et force l'import LDAP de) l'utilisateur côté Keycloak."""
        return self.kc.user_by_username(uid)

    def state(self, uid):
        i = self.store.identity(uid)
        return i["state"] if i else None

    # ------------------------------------------------------------------ JOINER : création
    def create(self, uid, first, last, mail, department, tenant="fabric", extra_roles=None, actor="system"):
        if self.ldap.get_user(uid):
            raise LifecycleError(f"{uid} existe déjà")
        pw = _password()
        self.ldap.add_user(uid, first, last, mail, department, tenant, pw, ACTIVE)
        groups = sorted(set(self._birthright(department)) | set(extra_roles or []))
        for g in groups:
            self.ldap.add_to_group(uid, g)
        ku = self._kc_user(uid)  # déclenche l'import via la fédération LDAP
        if ku:
            self.kc.update_user(ku["id"], {"enabled": True, "requiredActions": ["UPDATE_PASSWORD"],
                                           "attributes": {"department": department, "tenant": tenant, "employeeType": ACTIVE}})
        else:
            self.kc.create_user({"username": uid, "email": mail, "firstName": first, "lastName": last, "enabled": True,
                                 "emailVerified": True, "requiredActions": ["UPDATE_PASSWORD"],
                                 "attributes": {"department": [department], "tenant": [tenant], "employeeType": [ACTIVE]}})
        self.store.set_identity(uid, ACTIVE, tenant, department)
        self._log(uid, "created", actor, department=department, tenant=tenant, groups=groups)
        return {"uid": uid, "temporary_password": pw, "groups": groups}

    # ------------------------------------------------------------------ MOVER : modification
    def modify(self, uid, actor="system", department=None, mail=None, first=None, last=None, tenant=None):
        cur = self.ldap.get_user(uid)
        if not cur:
            raise LifecycleError(f"{uid} introuvable")
        ldap_changes, kc_attrs, changed = {}, {}, {}
        if mail and mail != cur["mail"]:
            ldap_changes["mail"] = mail
            changed["mail"] = [cur["mail"], mail]
        if first and first != cur["givenName"]:
            ldap_changes["givenName"] = first
            changed["givenName"] = [cur["givenName"], first]
        if last and last != cur["sn"]:
            ldap_changes["sn"] = last
            changed["sn"] = [cur["sn"], last]
        if tenant and tenant != cur["tenant"]:
            ldap_changes["businessCategory"] = tenant
            kc_attrs["tenant"] = tenant
            changed["tenant"] = [cur["tenant"], tenant]
        moved = department and department != cur["department"]
        if moved:
            ldap_changes["departmentNumber"] = department
            kc_attrs["department"] = department
            changed["department"] = [cur["department"], department]
        if first or last:
            ldap_changes["cn"] = f"{first or cur['givenName']} {last or cur['sn']}"
        if not changed:
            return {"uid": uid, "changed": {}}
        self.ldap.modify_user(uid, **ldap_changes)

        revoked, granted = [], []
        if moved:  # recalcul des droits birthright (on ne touche pas aux rôles privilégiés/demandés)
            old, new = set(self._birthright(cur["department"])), set(self._birthright(department))
            for g in sorted(old - new):
                if self.ldap.remove_from_group(uid, g):
                    revoked.append(g)
            for g in sorted(new - old):
                if self.ldap.add_to_group(uid, g):
                    granted.append(g)
        ku = self._kc_user(uid)
        if ku:
            attrs = dict(kc_attrs)
            upd = {"attributes": attrs}
            if mail:
                upd["email"] = mail
            if first:
                upd["firstName"] = first
            if last:
                upd["lastName"] = last
            self.kc.update_user(ku["id"], upd)
        self.store.set_identity(uid, self.state(uid) or ACTIVE, tenant, department)
        self._log(uid, "modified", actor, changed=changed, granted=granted, revoked=revoked)
        return {"uid": uid, "changed": changed, "granted": granted, "revoked": revoked}

    # ------------------------------------------------------------------ SUSPEND
    def suspend(self, uid, reason="manual", actor="system", strip_access=False):
        cur = self.ldap.get_user(uid)
        if not cur:
            raise LifecycleError(f"{uid} introuvable dans LDAP")
        if self.state(uid) == SUSPENDED:
            return {"uid": uid, "already": True}
        removed = []
        if strip_access:
            keep = set(self.lc.get("keep_on_leave", ["employees"]))
            for g in self.ldap.groups_of(uid):
                if g not in keep and self.ldap.remove_from_group(uid, g):
                    removed.append(g)
        self.ldap.modify_user(uid, employeeType=SUSPENDED)
        ku = self._kc_user(uid)
        if ku:
            self.kc.update_user(ku["id"], {"enabled": False, "attributes": {"employeeType": SUSPENDED}})
            self.kc.logout(ku["id"])
        self.store.set_identity(uid, SUSPENDED, cur["tenant"], cur["department"], meta={"removed_groups": removed, "reason": reason})
        self._log(uid, "suspended", actor, reason=reason, removed_groups=removed)
        return {"uid": uid, "removed_groups": removed}

    def reactivate(self, uid, actor="system"):
        cur = self.ldap.get_user(uid)
        if not cur:
            raise LifecycleError(f"{uid} introuvable")
        ident = self.store.identity(uid) or {"meta": {}}
        restored = []
        for g in ident["meta"].get("removed_groups", []):
            if self.ldap.add_to_group(uid, g):
                restored.append(g)
        self.ldap.modify_user(uid, employeeType=ACTIVE)
        ku = self._kc_user(uid)
        if ku:
            self.kc.update_user(ku["id"], {"enabled": True, "attributes": {"employeeType": ACTIVE}})
        self.store.set_identity(uid, ACTIVE, meta={"removed_groups": [], "reason": ""})
        self._log(uid, "reactivated", actor, restored_groups=restored)
        return {"uid": uid, "restored_groups": restored}

    # ------------------------------------------------------------------ DELETE
    def delete(self, uid, actor="system", force=False):
        if self.state(uid) != SUSPENDED and not force:
            raise LifecycleError(f"{uid} doit être suspendu avant suppression (ou utiliser force)")
        ku = self._kc_user(uid)
        if self.ldap.get_user(uid):
            self.ldap.delete_user(uid)
        if ku:
            self.kc.logout(ku["id"])
            self.kc.delete_user(ku["id"])
        self.store.set_identity(uid, DELETED)
        self._log(uid, "deleted", actor, forced=force)
        return {"uid": uid}

    # ------------------------------------------------------------------ rôles (accès)
    def grant_role(self, uid, role, actor="system"):
        if not self.ldap.get_user(uid):
            raise LifecycleError(f"{uid} introuvable")
        ok = self.ldap.add_to_group(uid, role)
        self._log(uid, "role_granted", actor, role=role, changed=ok)
        return ok

    def revoke_role(self, uid, role, actor="system"):
        ok = self.ldap.remove_from_group(uid, role)
        self._log(uid, "role_revoked", actor, role=role, changed=ok)
        return ok

    # ------------------------------------------------------------------ workflow d'approbation
    def request_access(self, uid, role, requester, reason=""):
        """Demande d'accès avec contrôle SoD + approbation pour les rôles privilégiés."""
        current = set(self.ldap.groups_of(uid)) | {role}
        for a, b in self.policy.get("sod_conflicts", []):
            if {a, b} <= current:
                rid = self.store.add_request(uid, role, requester, reason, "rejected_sod", f"conflit SoD {a}/{b}")
                self._log(uid, "access_rejected_sod", requester, role=role, request=rid)
                return {"id": rid, "status": "rejected_sod"}
        if role in self.policy.get("privileged_roles", []):
            rid = self.store.add_request(uid, role, requester, reason, "pending")
            self._log(uid, "access_requested", requester, role=role, request=rid, approval="required")
            return {"id": rid, "status": "pending"}
        rid = self.store.add_request(uid, role, requester, reason, "approved", "auto (non privilégié)")
        self.grant_role(uid, role, actor=f"auto:{requester}")
        self.store.decide_request(rid, "approved", "auto", "non privilégié")
        return {"id": rid, "status": "approved"}

    def decide(self, rid, decision, approver):
        r = self.store.request(rid)
        if not r or r["status"] != "pending":
            raise LifecycleError("demande introuvable ou déjà traitée")
        if approver == r["requester"] or approver == r["uid"]:
            raise LifecycleError("séparation des rôles : le demandeur ne peut pas approuver sa propre demande")
        if decision == "approve":
            self.grant_role(r["uid"], r["role"], actor=approver)
            self.store.decide_request(rid, "approved", approver)
        else:
            self.store.decide_request(rid, "rejected", approver)
        self._log(r["uid"], f"access_{decision}d" if decision == "approve" else "access_rejected", approver, role=r["role"], request=rid)
        return self.store.request(rid)

    # ------------------------------------------------------------------ synchro RH (CSV) + purge
    def hr_sync(self, csv_path, actor="hr-sync"):
        """Joiner/Mover/Leaver automatiques à partir du flux RH."""
        res = {"created": [], "modified": [], "suspended": [], "reactivated": [], "errors": []}
        with open(csv_path, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                uid, status = row["uid"].strip(), row["status"].strip().lower()
                try:
                    cur = self.ldap.get_user(uid)
                    if not cur and status == "active":
                        self.create(uid, row["first_name"], row["last_name"], row["mail"], row["department"], row.get("tenant") or "fabric", actor=actor)
                        res["created"].append(uid)
                    elif cur and status in ("terminated", "leave") and cur["status"] != SUSPENDED:
                        self.suspend(uid, reason=f"hr:{status}", actor=actor, strip_access=True)
                        res["suspended"].append(uid)
                    elif cur and status == "active" and cur["status"] == SUSPENDED:
                        self.reactivate(uid, actor=actor)
                        res["reactivated"].append(uid)
                    elif cur and status == "active":
                        out = self.modify(uid, actor=actor, department=row["department"], mail=row["mail"])
                        if out["changed"]:
                            res["modified"].append(uid)
                except Exception as exc:
                    res["errors"].append({"uid": uid, "error": str(exc)})
        return res

    def purge_expired(self, actor="retention-job"):
        """Supprime définitivement les identités suspendues depuis plus de `retention_days`."""
        days = self.lc.get("retention_days", 30)
        limit = time.time() - days * 86400
        out = []
        for i in self.store.identities(SUSPENDED):
            if i["state_since"] and i["state_since"] < limit:
                try:
                    self.delete(i["uid"], actor=actor)
                    out.append(i["uid"])
                except Exception as exc:  # pragma: no cover
                    emit.audit("lifecycle_error", uid=i["uid"], error=str(exc))
        return out
