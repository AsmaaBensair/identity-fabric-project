"""Client minimal de l'API Admin Keycloak (compte de service, un client par realm)."""
import time

import requests


class KC:
    def __init__(self, base, realm, client_id, client_secret, timeout=15):
        self.base, self.realm = base.rstrip("/"), realm
        self.client_id, self.client_secret = client_id, client_secret
        self.timeout = timeout
        self._tok, self._exp = None, 0
        self.s = requests.Session()

    # ------------------------------------------------------------------ auth / http
    def _token(self):
        if self._tok and time.time() < self._exp - 20:
            return self._tok
        r = self.s.post(
            f"{self.base}/realms/{self.realm}/protocol/openid-connect/token",
            data={"grant_type": "client_credentials", "client_id": self.client_id, "client_secret": self.client_secret},
            timeout=self.timeout)
        r.raise_for_status()
        j = r.json()
        self._tok, self._exp = j["access_token"], time.time() + j.get("expires_in", 60)
        return self._tok

    def _req(self, method, path, **kw):
        url = f"{self.base}/admin/realms/{self.realm}{path}"
        for attempt in (1, 2):
            h = {"Authorization": f"Bearer {self._token()}"}
            r = self.s.request(method, url, headers=h, timeout=self.timeout, **kw)
            if r.status_code == 401 and attempt == 1:
                self._tok = None
                continue
            break
        r.raise_for_status()
        return r.json() if r.content and "json" in r.headers.get("content-type", "") else None

    # ------------------------------------------------------------------ users
    def users(self, page=100):
        """Tous les utilisateurs (inclut les comptes LDAP importés à la volée via search=*)."""
        seen, out = set(), []
        for params in ({"search": "*"}, {}):
            first = 0
            while True:
                batch = self._req("GET", "/users", params={**params, "first": first, "max": page, "briefRepresentation": "false"}) or []
                for u in batch:
                    if u["id"] not in seen:
                        seen.add(u["id"])
                        out.append(u)
                if len(batch) < page:
                    break
                first += page
        return out

    def user_by_username(self, username):
        res = self._req("GET", "/users", params={"username": username, "exact": "true", "briefRepresentation": "false"}) or []
        return res[0] if res else None

    def get_user(self, uid):
        return self._req("GET", f"/users/{uid}")

    def create_user(self, rep):
        r = self.s.post(f"{self.base}/admin/realms/{self.realm}/users", json=rep,
                        headers={"Authorization": f"Bearer {self._token()}"}, timeout=self.timeout)
        r.raise_for_status()
        return r.headers["Location"].rsplit("/", 1)[-1]

    def update_user(self, uid, changes):
        """Lecture-fusion-écriture (évite d'écraser les attributs non fournis)."""
        cur = self.get_user(uid)
        attrs = dict(cur.get("attributes") or {})
        attrs.update({k: (v if isinstance(v, list) else [v]) for k, v in (changes.pop("attributes", {}) or {}).items()})
        cur.update(changes)
        cur["attributes"] = attrs
        self._req("PUT", f"/users/{uid}", json=cur)

    def delete_user(self, uid):
        self._req("DELETE", f"/users/{uid}")

    def logout(self, uid):
        self._req("POST", f"/users/{uid}/logout")

    def credentials(self, uid):
        return self._req("GET", f"/users/{uid}/credentials") or []

    def add_required_action(self, uid, action):
        u = self.get_user(uid)
        acts = set(u.get("requiredActions") or [])
        acts.add(action)
        self.update_user(uid, {"requiredActions": sorted(acts)})

    # ------------------------------------------------------------------ roles
    def user_roles(self, uid):
        """Rôles realm effectifs (directs + groupes + rôles issus du mapper LDAP)."""
        return self._req("GET", f"/users/{uid}/role-mappings/realm/composite") or []

    def user_direct_roles(self, uid):
        return self._req("GET", f"/users/{uid}/role-mappings/realm") or []

    def role(self, name):
        return self._req("GET", f"/roles/{name}")

    def add_role(self, uid, name):
        self._req("POST", f"/users/{uid}/role-mappings/realm", json=[self.role(name)])

    def remove_role(self, uid, name):
        self._req("DELETE", f"/users/{uid}/role-mappings/realm", json=[self.role(name)])

    # ------------------------------------------------------------------ events
    def _paged(self, path, params, page=500, limit=5000):
        out, first = [], 0
        while first < limit:
            batch = self._req("GET", path, params={**params, "first": first, "max": page}) or []
            out.extend(batch)
            if len(batch) < page:
                break
            first += page
        return out

    def events(self, **params):
        return self._paged("/events", params)

    def admin_events(self, **params):
        return self._paged("/admin-events", params)

    def last_login(self, uid):
        ev = self._req("GET", "/events", params={"user": uid, "type": "LOGIN", "first": 0, "max": 1}) or []
        return ev[0]["time"] if ev else None
