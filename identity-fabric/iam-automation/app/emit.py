"""Audit + intégrations sortantes (stdout JSON, Elasticsearch, e-mail SOC), toutes en 'best effort'."""
import datetime as dt
import json
import logging
import smtplib
from email.message import EmailMessage

import requests

from . import config as C

log = logging.getLogger("iam-automation")


def _now():
    return dt.datetime.now(dt.timezone.utc)


def audit(kind, **fields):
    """Journalise un évènement d'audit IAM (stdout -> docker logs, + index iam-audit-* dans Elasticsearch)."""
    doc = {"@timestamp": _now().isoformat(), "service": "iam-automation", "kind": kind, **fields}
    print(json.dumps(doc, ensure_ascii=False, default=str), flush=True)
    index_doc("iam-audit", doc)


def index_doc(prefix, doc):
    if not C.ES_URL:
        return False
    try:
        idx = f"{prefix}-{_now():%Y.%m.%d}"
        r = requests.post(f"{C.ES_URL}/{idx}/_doc", json=doc, timeout=3)
        return r.ok
    except Exception:
        return False


def notify(subject, body):
    """E-mail vers la boîte SOC (MailHog en lab)."""
    if not C.SMTP_HOST:
        return False
    try:
        m = EmailMessage()
        m["From"], m["To"], m["Subject"] = "iam-automation@fabric.local", C.SOC_MAILBOX, f"[IAM] {subject}"
        m.set_content(body)
        with smtplib.SMTP(C.SMTP_HOST, C.SMTP_PORT, timeout=5) as s:
            s.send_message(m)
        return True
    except Exception as exc:  # pragma: no cover
        log.warning("notify failed: %s", exc)
        return False


def setup_kibana():
    """Crée les data views Kibana (idempotent, best effort)."""
    if not C.KIBANA_URL:
        return
    views = [("iam-keycloak-*", "IAM - Keycloak events"), ("iam-wazuh-*", "IAM - Wazuh alerts"),
             ("iam-audit-*", "IAM - Automation audit"), ("iam-findings-*", "IAM - Findings")]
    for title, name in views:
        try:
            requests.post(f"{C.KIBANA_URL}/api/data_views/data_view",
                          json={"data_view": {"title": title, "name": name, "timeFieldName": "@timestamp"}},
                          headers={"kbn-xsrf": "true"}, timeout=5)
        except Exception:
            return
