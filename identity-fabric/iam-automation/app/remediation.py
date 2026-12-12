"""Automatisation correctrice : applique la politique `remediation.auto` à chaque finding.

Garde-fous : mode dry-run, comptes break-glass jamais modifiés, toute action est journalisée
(SQLite + audit/ELK) et réversible via le moteur de cycle de vie (reactivate / grant_role)."""
from . import emit


class Remediator:
    def __init__(self, store, kcs, ldap, lifecycle, policy, mode):
        self.store, self.kcs, self.ldap, self.lc, self.policy, self.mode = store, kcs, ldap, lifecycle, policy, mode
        self.workforce = lifecycle.kc.realm

    def action_for(self, finding):
        return self.policy["remediation"]["auto"].get(finding["type"], "notify_only")

    def apply(self, fid, finding=None, force=False):
        f = finding or self.store.finding(fid)
        action = self.action_for(f)
        subject = f["subject"]
        detail = f["detail"] if isinstance(f["detail"], dict) else {}
        mode = "enforce" if force else self.mode

        if subject in self.policy.get("break_glass_users", []):
            return self._done(fid, action, subject, "exclu (break-glass) : alerte uniquement", mode, ok=False, status="pending_manual")
        if action == "notify_only":
            emit.notify(f"{f['severity'].upper()} {f['type']}", f"{f['title']}\n\n{detail}")
            return self._done(fid, "notify_only", subject, "notification SOC envoyée (action manuelle requise)", mode, ok=False, status="pending_manual")
        if mode == "dry-run":
            return self._done(fid, action, subject, "DRY-RUN : aucune modification appliquée", mode, ok=False, status="open")
        try:
            res = getattr(self, f"_{action}")(f, detail)
        except Exception as exc:
            emit.notify(f"ÉCHEC remédiation {action}", f"{f['title']}\n{exc}")
            return self._done(fid, action, subject, f"ERREUR: {exc}", mode, ok=False, status="open")
        emit.notify(f"Remédiation appliquée : {action}", f"{f['title']}\nRésultat : {res}")
        return self._done(fid, action, subject, res, mode, ok=True, status="remediated")

    # ------------------------------------------------------------------ actions
    def _suspend_account(self, f, d):
        if f["realm"] == self.workforce and self.ldap.get_user(f["subject"]):
            self.lc.suspend(f["subject"], reason="dormant", actor="iam-automation")
            return "identité suspendue (LDAP employeeType=suspended + Keycloak désactivé + sessions révoquées)"
        kc = self.kcs[f["realm"]]
        kc.update_user(d["user_id"], {"enabled": False})
        kc.logout(d["user_id"])
        return "compte Keycloak désactivé et sessions révoquées"

    def _revoke_role(self, f, d):
        kc, role, uid = self.kcs[f["realm"]], d["role"], d["user_id"]
        steps = []
        if role in {r["name"] for r in kc.user_direct_roles(uid)}:
            kc.remove_role(uid, role)
            steps.append("mapping Keycloak retiré")
        if f["realm"] == self.workforce and role in self.ldap.groups_of(f["subject"]):
            self.lc.revoke_role(f["subject"], role, actor="iam-automation")
            steps.append("retiré du groupe LDAP")
        kc.logout(uid)
        steps.append("sessions révoquées")
        return f"rôle « {role} » révoqué : " + ", ".join(steps)

    def _enforce_totp(self, f, d):
        self.kcs[f["realm"]].add_required_action(d["user_id"], "CONFIGURE_TOTP")
        return "action requise CONFIGURE_TOTP ajoutée (MFA obligatoire à la prochaine connexion)"

    def _disable_and_logout(self, f, d):
        kc = self.kcs[f["realm"]]
        kc.update_user(d["user_id"], {"enabled": False})
        kc.logout(d["user_id"])
        return "compte désactivé et sessions révoquées"

    # ------------------------------------------------------------------ journalisation
    def _done(self, fid, action, target, result, mode, ok, status):
        self.store.add_remediation(fid, action, target, result, mode, ok)
        self.store.set_finding_status(fid, status)
        emit.audit("remediation", finding_id=fid, action=action, target=target, result=result, mode=mode, ok=ok)
        return {"finding": fid, "action": action, "result": result, "ok": ok, "status": status}
