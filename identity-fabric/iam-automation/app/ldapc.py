"""Opérations OpenLDAP (ldap3) : comptes inetOrgPerson + groupes groupOfNames."""
from ldap3 import ALL, MODIFY_ADD, MODIFY_DELETE, MODIFY_REPLACE, Connection, Server
from ldap3.core.exceptions import LDAPNoSuchAttributeResult, LDAPAttributeOrValueExistsResult
from ldap3.utils.hashed import hashed
from ldap3 import HASHED_SALTED_SHA

from . import config as C


class LDAP:
    def __init__(self, uri=None, bind_dn=None, password=None):
        self.server = Server(uri or C.LDAP_URI, get_info=ALL, connect_timeout=5)
        self.bind_dn = bind_dn or C.LDAP_BIND_DN
        self.password = password if password is not None else C.LDAP_BIND_PASSWORD

    def _conn(self):
        return Connection(self.server, user=self.bind_dn, password=self.password, auto_bind=True, receive_timeout=10)

    @staticmethod
    def user_dn(uid):
        return f"uid={uid},{C.PEOPLE_DN}"

    @staticmethod
    def group_dn(cn):
        return f"cn={cn},{C.GROUPS_DN}"

    # ------------------------------------------------------------------ lecture
    def get_user(self, uid):
        with self._conn() as c:
            c.search(C.PEOPLE_DN, f"(&(objectClass=inetOrgPerson)(uid={_esc(uid)}))", attributes=["*"])
            if not c.entries:
                return None
            e = c.entries[0]
            return {
                "dn": e.entry_dn, "uid": uid,
                "mail": _one(e, "mail"), "cn": _one(e, "cn"), "givenName": _one(e, "givenName"), "sn": _one(e, "sn"),
                "department": _one(e, "departmentNumber"), "tenant": _one(e, "businessCategory"),
                "status": _one(e, "employeeType") or "active",
            }

    def list_users(self):
        with self._conn() as c:
            c.search(C.PEOPLE_DN, "(objectClass=inetOrgPerson)", attributes=["uid", "employeeType", "departmentNumber", "mail"])
            return [{"uid": _one(e, "uid"), "status": _one(e, "employeeType") or "active",
                     "department": _one(e, "departmentNumber"), "mail": _one(e, "mail")} for e in c.entries]

    def groups_of(self, uid):
        with self._conn() as c:
            c.search(C.GROUPS_DN, f"(&(objectClass=groupOfNames)(member={self.user_dn(uid)}))", attributes=["cn"])
            return sorted(_one(e, "cn") for e in c.entries)

    def group_members(self, cn):
        with self._conn() as c:
            c.search(C.GROUPS_DN, f"(&(objectClass=groupOfNames)(cn={_esc(cn)}))", attributes=["member"])
            if not c.entries:
                return []
            return [m for m in c.entries[0].member.values if m != C.LDAP_PLACEHOLDER_MEMBER]

    # ------------------------------------------------------------------ écriture
    def add_user(self, uid, first, last, mail, department, tenant, password, status="active"):
        attrs = {
            "uid": uid, "cn": f"{first} {last}", "sn": last, "givenName": first, "mail": mail,
            "departmentNumber": department, "businessCategory": tenant, "employeeType": status,
            "userPassword": hashed(HASHED_SALTED_SHA, password),
        }
        with self._conn() as c:
            if not c.add(self.user_dn(uid), "inetOrgPerson", attrs):
                raise RuntimeError(f"LDAP add_user {uid}: {c.result}")

    def modify_user(self, uid, **attrs):
        """attrs : clés LDAP -> valeur (str) ; valeur None = suppression de l'attribut."""
        changes = {k: [(MODIFY_REPLACE, [v] if v is not None else [])] for k, v in attrs.items()}
        with self._conn() as c:
            if not c.modify(self.user_dn(uid), changes):
                raise RuntimeError(f"LDAP modify_user {uid}: {c.result}")

    def delete_user(self, uid):
        for g in self.groups_of(uid):
            self.remove_from_group(uid, g)
        with self._conn() as c:
            if not c.delete(self.user_dn(uid)):
                raise RuntimeError(f"LDAP delete_user {uid}: {c.result}")

    def add_to_group(self, uid, cn):
        with self._conn() as c:
            try:
                c.modify(self.group_dn(cn), {"member": [(MODIFY_ADD, [self.user_dn(uid)])]})
            except LDAPAttributeOrValueExistsResult:
                return False
            return c.result["result"] == 0

    def remove_from_group(self, uid, cn):
        with self._conn() as c:
            try:
                c.modify(self.group_dn(cn), {"member": [(MODIFY_DELETE, [self.user_dn(uid)])]})
            except LDAPNoSuchAttributeResult:
                return False
            return c.result["result"] == 0


def _one(entry, attr):
    try:
        v = entry[attr].value
    except Exception:
        return None
    if isinstance(v, list):
        return v[0] if v else None
    return v


def _esc(s):
    return "".join(f"\\{ord(ch):02x}" if ch in '\\*()\0' else ch for ch in str(s))
