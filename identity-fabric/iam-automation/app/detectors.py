"""Détecteurs IAM. Chaque détecteur retourne une liste de findings (dict) :
   {type, severity, realm, subject, title, detail, fingerprint}
Un finding est identifié par son `fingerprint` (déduplication / résolution automatique)."""
import datetime as dt
import time

DAY_MS = 86_400_000


def _fp(*parts):
    return "|".join(str(p) for p in parts)


def _finding(type_, severity, realm, subject, title, detail, fp):
    return {"type": type_, "severity": severity, "realm": realm, "subject": subject,
            "title": title, "detail": detail, "fingerprint": fp}


def _date(ms):
    return dt.datetime.fromtimestamp(ms / 1000, dt.timezone.utc).strftime("%Y-%m-%d")


# ----------------------------------------------------------------------------- comptes dormants
def dormant_accounts(kc, realm, users, policy, user_roles):
    cfg = policy["dormant"]
    days = cfg["days"]
    now_ms = int(time.time() * 1000)
    since_ms = now_ms - days * DAY_MS
    active_ids = {e.get("userId") for e in kc.events(type="LOGIN", dateFrom=_date(since_ms)) if e.get("time", 0) >= since_ms}
    priv = set(policy["privileged_roles"])
    out = []
    for u in users:
        name = u["username"]
        if any(name.startswith(p) for p in cfg.get("exempt_prefixes", [])):
            continue
        if u["id"] in active_ids or not u.get("enabled", True):
            continue
        created = u.get("createdTimestamp", now_ms)
        if created > since_ms:  # période de grâce : compte plus récent que le seuil
            continue
        last = kc.last_login(u["id"])
        idle_days = int((now_ms - (last or created)) / DAY_MS)
        is_priv = bool(priv & user_roles.get(u["id"], set()))
        sev = "high" if is_priv else "medium"
        out.append(_finding(
            "DORMANT_ACCOUNT", sev, realm, name,
            f"Compte dormant : {name} (aucune connexion depuis {idle_days} j)",
            {"user_id": u["id"], "last_login": _date(last) if last else "jamais", "idle_days": idle_days,
             "created": _date(created), "privileged": is_priv, "threshold_days": days},
            _fp("DORMANT", realm, name)))
    return out


# ----------------------------------------------------------------------------- escalade de privilèges
def privilege_escalation(kc, realm, users, policy, user_roles):
    priv, baseline = set(policy["privileged_roles"]), policy.get("baseline", {})
    out = []
    admin_events = None
    for u in users:
        name = u["username"]
        for role in sorted(priv & user_roles.get(u["id"], set())):
            if name in baseline.get(role, []):
                continue
            if admin_events is None:
                try:
                    since = _date(int(time.time() * 1000) - 7 * DAY_MS)
                    admin_events = kc.admin_events(resourceTypes="REALM_ROLE_MAPPING", operationTypes="CREATE", dateFrom=since)
                except Exception:
                    admin_events = []
            actor = next(({"by": (e.get("authDetails") or {}).get("userId"), "ip": (e.get("authDetails") or {}).get("ipAddress"),
                           "at": _date(e["time"])}
                          for e in admin_events if f"users/{u['id']}/" in (e.get("resourcePath") or "")), None)
            out.append(_finding(
                "PRIVILEGE_ESCALATION", "critical", realm, name,
                f"Escalade de privilèges : {name} détient le rôle privilégié « {role} » hors baseline",
                {"user_id": u["id"], "role": role, "approved_holders": baseline.get(role, []),
                 "granted_via": actor or "groupe LDAP / mapping indirect (non attribuable)"},
                _fp("ESCALATION", realm, name, role)))
    return out


# ----------------------------------------------------------------------------- MFA manquant
def mfa_missing(kc, realm, users, policy, user_roles):
    if not policy.get("mfa", {}).get("required_for_privileged"):
        return []
    priv, out = set(policy["privileged_roles"]), []
    for u in users:
        held = priv & user_roles.get(u["id"], set())
        if not held or not u.get("enabled", True):
            continue
        if not any(c.get("type") == "otp" for c in kc.credentials(u["id"])):
            out.append(_finding(
                "MFA_MISSING_PRIVILEGED", "high", realm, u["username"],
                f"Compte privilégié sans MFA : {u['username']} ({', '.join(sorted(held))})",
                {"user_id": u["id"], "roles": sorted(held)}, _fp("MFA", realm, u["username"])))
    return out


# ----------------------------------------------------------------------------- SoD
def sod_violations(realm, users, policy, user_roles):
    out = []
    for u in users:
        roles = user_roles.get(u["id"], set())
        for a, b in policy.get("sod_conflicts", []):
            if a in roles and b in roles:
                out.append(_finding(
                    "SOD_VIOLATION", "high", realm, u["username"],
                    f"Violation SoD : {u['username']} cumule « {a} » et « {b} »",
                    {"user_id": u["id"], "conflict": [a, b]}, _fp("SOD", realm, u["username"], a, b)))
    return out


# ----------------------------------------------------------------------------- leavers / orphelins (LDAP vs Keycloak)
def leaver_and_orphans(realm, users, ldap):
    out = []
    ldap_users = {x["uid"]: x for x in ldap.list_users()}
    for u in users:
        name = u["username"]
        if not u.get("federationLink"):  # comptes locaux / brokered : hors périmètre LDAP
            continue
        entry = ldap_users.get(name)
        if entry is None:
            if u.get("enabled", True):
                out.append(_finding(
                    "ORPHAN_ACCOUNT", "high", realm, name,
                    f"Compte orphelin : {name} supprimé de LDAP mais encore actif dans Keycloak",
                    {"user_id": u["id"]}, _fp("ORPHAN", realm, name)))
        elif entry["status"] in ("suspended", "terminated") and u.get("enabled", True):
            out.append(_finding(
                "LEAVER_STILL_ACTIVE", "high", realm, name,
                f"Départ non propagé : {name} est « {entry['status']} » dans LDAP mais actif dans Keycloak",
                {"user_id": u["id"], "ldap_status": entry["status"]}, _fp("LEAVER", realm, name)))
    return out


# ----------------------------------------------------------------------------- brute force / spraying
def bruteforce(kc, realm, policy):
    cfg = policy["bruteforce"]
    now_ms = int(time.time() * 1000)
    since_ms = now_ms - cfg["window_minutes"] * 60_000
    evs = [e for e in kc.events(type="LOGIN_ERROR", dateFrom=_date(since_ms)) if e.get("time", 0) >= since_ms]
    by_ip = {}
    for e in evs:
        by_ip.setdefault(e.get("ipAddress", "?"), []).append(e)
    out = []
    bucket = dt.datetime.fromtimestamp(now_ms / 1000, dt.timezone.utc).strftime("%Y%m%d%H")
    for ip, lst in by_ip.items():
        users = {(e.get("details") or {}).get("username") or e.get("userId") for e in lst}
        if len(users) >= cfg["spray_distinct_users"] and len(lst) >= cfg["spray_distinct_users"]:
            out.append(_finding(
                "PASSWORD_SPRAY", "high", realm, ip,
                f"Password spraying : {ip} cible {len(users)} comptes ({len(lst)} échecs / {cfg['window_minutes']} min)",
                {"ip": ip, "failures": len(lst), "distinct_users": len(users)}, _fp("SPRAY", realm, ip, bucket)))
        elif len(lst) >= cfg["threshold"]:
            out.append(_finding(
                "BRUTE_FORCE", "high", realm, ip,
                f"Brute force : {len(lst)} échecs de connexion depuis {ip} en {cfg['window_minutes']} min",
                {"ip": ip, "failures": len(lst), "distinct_users": len(users)}, _fp("BF", realm, ip, bucket)))
    return out
