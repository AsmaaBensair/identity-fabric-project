"""Configuration : variables d'environnement + politique YAML."""
import os
import pathlib

import yaml


def env(key, default=None):
    return os.environ.get(key, default)


KC_URL = env("KC_URL", "http://keycloak:8080").rstrip("/")
KC_REALMS = [r.strip() for r in env("KC_REALMS", "workforce,customers").split(",") if r.strip()]
WORKFORCE_REALM = env("WORKFORCE_REALM", "workforce")
CLIENT_ID = env("IAM_AUTOMATION_CLIENT", "iam-automation")
CLIENT_SECRET = env("IAM_AUTOMATION_SECRET", "")

LDAP_URI = env("LDAP_URI", "ldap://openldap:389")
LDAP_BASE = env("LDAP_BASE", "dc=fabric,dc=local")
LDAP_BIND_DN = env("LDAP_BIND_DN", "cn=admin,dc=fabric,dc=local")
LDAP_BIND_PASSWORD = env("LDAP_BIND_PASSWORD", "")
PEOPLE_DN = f"ou=people,{LDAP_BASE}"
GROUPS_DN = f"ou=groups,{LDAP_BASE}"
LDAP_PLACEHOLDER_MEMBER = f"cn=placeholder,{LDAP_BASE}"

ES_URL = env("ES_URL", "")
KIBANA_URL = env("KIBANA_URL", "")
SMTP_HOST = env("SMTP_HOST", "")
SMTP_PORT = int(env("SMTP_PORT", "1025"))
SOC_MAILBOX = env("SOC_MAILBOX", "soc@fabric.local")

SCAN_INTERVAL = int(env("SCAN_INTERVAL_SECONDS", "120"))
REPORT_INTERVAL_HOURS = float(env("REPORT_INTERVAL_HOURS", "24"))
REMEDIATION_MODE = env("REMEDIATION_MODE", "enforce")  # enforce | dry-run

DATA_DIR = pathlib.Path(env("DATA_DIR", "./var/data"))
REPORT_DIR = pathlib.Path(env("REPORT_DIR", "./var/reports"))
POLICY_FILE = pathlib.Path(env("POLICY_FILE", pathlib.Path(__file__).resolve().parent.parent / "config" / "policy.yaml"))
HR_FEED = pathlib.Path(env("HR_FEED", pathlib.Path(__file__).resolve().parent.parent / "data" / "hr_feed.csv"))


def load_policy():
    with open(POLICY_FILE, encoding="utf-8") as fh:
        return yaml.safe_load(fh)
