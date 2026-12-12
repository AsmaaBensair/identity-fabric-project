"""Stockage SQLite : données métier de démonstration + journal d'accès (audit)."""
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects(
  id INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, name TEXT NOT NULL,
  status TEXT NOT NULL, owner TEXT NOT NULL, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS invoices(
  id INTEGER PRIMARY KEY AUTOINCREMENT, reference TEXT NOT NULL, customer TEXT NOT NULL,
  amount REAL NOT NULL, currency TEXT NOT NULL, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS announcements(
  id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, body TEXT NOT NULL, published_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS access_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, subject TEXT, username TEXT, tenant TEXT,
  roles TEXT, method TEXT, path TEXT, decision TEXT NOT NULL, reason TEXT, status INTEGER, ip TEXT);
CREATE INDEX IF NOT EXISTS idx_access_ts ON access_log(ts DESC);
"""

_DAY = 86400


def connect(path):
    con = sqlite3.connect(path, timeout=10)
    con.row_factory = sqlite3.Row
    return con


def init_db(path):
    con = connect(path)
    with con:
        con.executescript(SCHEMA)
        if con.execute("SELECT COUNT(*) FROM projects").fetchone()[0] == 0:
            now = time.time()
            con.executemany(
                "INSERT INTO projects(tenant,name,status,owner,created_at) VALUES(?,?,?,?,?)",
                [
                    ("fabric", "Migration SSO", "active", "bob.durand", now - 40 * _DAY),
                    ("fabric", "Déploiement MFA", "active", "carol.benali", now - 25 * _DAY),
                    ("fabric", "Revue des accès T4", "planned", "carol.benali", now - 5 * _DAY),
                    ("acme", "Portail fournisseurs ACME", "active", "alice.acme", now - 30 * _DAY),
                    ("acme", "Intégration ERP ACME", "planned", "alice.acme", now - 8 * _DAY),
                    ("globex", "Interconnexion Globex", "active", "alice.globex", now - 12 * _DAY),
                ])
            con.executemany(
                "INSERT INTO invoices(reference,customer,amount,currency,status) VALUES(?,?,?,?,?)",
                [
                    ("FAC-2026-0141", "ACME Corp", 18500.00, "EUR", "paid"),
                    ("FAC-2026-0142", "Globex Inc", 9200.50, "EUR", "pending"),
                    ("FAC-2026-0143", "ACME Corp", 4300.00, "EUR", "overdue"),
                    ("FAC-2026-0144", "Globex Inc", 12750.00, "EUR", "paid"),
                ])
            con.executemany(
                "INSERT INTO announcements(title,body,published_at) VALUES(?,?,?)",
                [
                    ("MFA obligatoire pour les comptes privilégiés",
                     "Tous les administrateurs doivent enrôler un second facteur avant la fin du mois.", now - 2 * _DAY),
                    ("Nouveau partenaire : Globex Inc",
                     "Globex se connecte désormais via SAML 2.0 grâce au hub de fédération.", now - 9 * _DAY),
                    ("Recertification trimestrielle des accès",
                     "La campagne midPoint démarre lundi ; les managers doivent valider les droits de leur équipe.", now - 14 * _DAY),
                ])
    con.close()


def log_access(path, entry):
    con = connect(path)
    with con:
        con.execute(
            "INSERT INTO access_log(ts,subject,username,tenant,roles,method,path,decision,reason,status,ip) "
            "VALUES(:ts,:subject,:username,:tenant,:roles,:method,:path,:decision,:reason,:status,:ip)", entry)
    con.close()
