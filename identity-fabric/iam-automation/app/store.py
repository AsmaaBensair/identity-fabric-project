"""Persistance SQLite : findings, remédiations, cycle de vie, identités, demandes d'accès."""
import json
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY AUTOINCREMENT, fingerprint TEXT UNIQUE, type TEXT, severity TEXT,
  realm TEXT, subject TEXT, title TEXT, detail TEXT, status TEXT DEFAULT 'open',
  first_seen REAL, last_seen REAL, resolved_at REAL);
CREATE TABLE IF NOT EXISTS remediations(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, finding_id INTEGER, action TEXT, target TEXT,
  result TEXT, mode TEXT, ok INTEGER);
CREATE TABLE IF NOT EXISTS lifecycle(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, uid TEXT, event TEXT, actor TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS identities(
  uid TEXT PRIMARY KEY, state TEXT, state_since REAL, tenant TEXT, department TEXT, meta TEXT);
CREATE TABLE IF NOT EXISTS requests(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, uid TEXT, role TEXT, requester TEXT, reason TEXT,
  status TEXT, approver TEXT, decided_ts REAL, note TEXT);
CREATE TABLE IF NOT EXISTS scans(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, duration REAL, users INTEGER, findings INTEGER, summary TEXT);
"""

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.db.executescript(SCHEMA)
            self.db.commit()

    def _q(self, sql, args=()):
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def _x(self, sql, args=()):
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur.lastrowid

    # ------------------------------------------------------------------ findings
    def upsert_finding(self, f):
        """Retourne (id, is_new)."""
        now = time.time()
        row = self._q("SELECT id,status FROM findings WHERE fingerprint=?", (f["fingerprint"],))
        detail = json.dumps(f.get("detail", {}), ensure_ascii=False, default=str)
        if row:
            fid, status = row[0]["id"], row[0]["status"]
            reopen = status in ("resolved", "remediated")  # re-détecté après correction => nouvelle remédiation
            self._x("UPDATE findings SET last_seen=?, detail=?, severity=?, status=CASE WHEN status IN ('resolved','remediated') THEN 'open' ELSE status END, resolved_at=CASE WHEN status IN ('resolved','remediated') THEN NULL ELSE resolved_at END WHERE id=?",
                    (now, detail, f["severity"], fid))
            return fid, reopen
        fid = self._x("INSERT INTO findings(fingerprint,type,severity,realm,subject,title,detail,status,first_seen,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?)",
                      (f["fingerprint"], f["type"], f["severity"], f.get("realm"), f.get("subject"), f["title"], detail, "open", now, now))
        return fid, True

    def set_finding_status(self, fid, status):
        self._x("UPDATE findings SET status=?, resolved_at=? WHERE id=?",
                (status, time.time() if status in ("remediated", "resolved") else None, fid))

    def resolve_missing(self, seen_fps, scanned_types):
        """Les findings ouverts/remédiés non revus lors d'un scan complet passent à 'resolved'."""
        rows = self._q("SELECT id,fingerprint,type FROM findings WHERE status IN ('open','remediated','pending_manual')")
        n = 0
        for r in rows:
            if r["type"] in scanned_types and r["fingerprint"] not in seen_fps:
                self.set_finding_status(r["id"], "resolved")
                n += 1
        return n

    def findings(self, status=None, limit=500):
        sql, args = "SELECT * FROM findings", ()
        if status:
            sql, args = sql + " WHERE status IN (%s)" % ",".join("?" * len(status.split(","))), tuple(status.split(","))
        rows = self._q(sql + " ORDER BY last_seen DESC LIMIT ?", args + (limit,))
        for r in rows:
            r["detail"] = json.loads(r["detail"] or "{}")
        rows.sort(key=lambda r: (SEV_ORDER.get(r["severity"], 9), -r["last_seen"]))
        return rows

    def finding(self, fid):
        rows = self._q("SELECT * FROM findings WHERE id=?", (fid,))
        if rows:
            rows[0]["detail"] = json.loads(rows[0]["detail"] or "{}")
        return rows[0] if rows else None

    # ------------------------------------------------------------------ remediations / lifecycle
    def add_remediation(self, finding_id, action, target, result, mode, ok):
        return self._x("INSERT INTO remediations(ts,finding_id,action,target,result,mode,ok) VALUES(?,?,?,?,?,?,?)",
                       (time.time(), finding_id, action, target, str(result)[:500], mode, int(bool(ok))))

    def remediations(self, limit=200):
        return self._q("SELECT * FROM remediations ORDER BY ts DESC LIMIT ?", (limit,))

    def add_lifecycle(self, uid, event, actor, detail=None):
        return self._x("INSERT INTO lifecycle(ts,uid,event,actor,detail) VALUES(?,?,?,?,?)",
                       (time.time(), uid, event, actor, json.dumps(detail or {}, ensure_ascii=False, default=str)))

    def lifecycle(self, limit=200, since=0):
        rows = self._q("SELECT * FROM lifecycle WHERE ts>=? ORDER BY ts DESC LIMIT ?", (since, limit))
        for r in rows:
            r["detail"] = json.loads(r["detail"] or "{}")
        return rows

    # ------------------------------------------------------------------ identités
    def set_identity(self, uid, state, tenant=None, department=None, meta=None):
        cur = self.identity(uid)
        m = (cur or {}).get("meta") or {}
        m.update(meta or {})
        self._x("INSERT OR REPLACE INTO identities(uid,state,state_since,tenant,department,meta) VALUES(?,?,?,?,?,?)",
                (uid, state, time.time() if not cur or cur["state"] != state else cur["state_since"],
                 tenant or (cur or {}).get("tenant"), department or (cur or {}).get("department"),
                 json.dumps(m, ensure_ascii=False)))

    def identity(self, uid):
        r = self._q("SELECT * FROM identities WHERE uid=?", (uid,))
        if r:
            r[0]["meta"] = json.loads(r[0]["meta"] or "{}")
        return r[0] if r else None

    def identities(self, state=None):
        rows = self._q("SELECT * FROM identities" + (" WHERE state=?" if state else ""), (state,) if state else ())
        for r in rows:
            r["meta"] = json.loads(r["meta"] or "{}")
        return rows

    # ------------------------------------------------------------------ demandes d'accès
    def add_request(self, uid, role, requester, reason, status, note=""):
        return self._x("INSERT INTO requests(ts,uid,role,requester,reason,status,note) VALUES(?,?,?,?,?,?,?)",
                       (time.time(), uid, role, requester, reason, status, note))

    def request(self, rid):
        r = self._q("SELECT * FROM requests WHERE id=?", (rid,))
        return r[0] if r else None

    def requests(self, limit=100):
        return self._q("SELECT * FROM requests ORDER BY ts DESC LIMIT ?", (limit,))

    def decide_request(self, rid, status, approver, note=""):
        self._x("UPDATE requests SET status=?, approver=?, decided_ts=?, note=? WHERE id=?",
                (status, approver, time.time(), note, rid))

    # ------------------------------------------------------------------ scans
    def add_scan(self, duration, users, findings, summary):
        return self._x("INSERT INTO scans(ts,duration,users,findings,summary) VALUES(?,?,?,?,?)",
                       (time.time(), duration, users, findings, json.dumps(summary, default=str)))

    def last_scan(self):
        r = self._q("SELECT * FROM scans ORDER BY ts DESC LIMIT 1")
        if r:
            r[0]["summary"] = json.loads(r[0]["summary"] or "{}")
        return r[0] if r else None

    def scans(self, limit=50):
        return self._q("SELECT ts,duration,users,findings FROM scans ORDER BY ts DESC LIMIT ?", (limit,))
