"""Rapport d'audit IAM automatisé (PDF, ReportLab) - généré à partir de la base d'état (SQLite)."""
import datetime as dt
import time

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle)

NAVY, TEAL, GREY = colors.HexColor("#8E0B20"), colors.HexColor("#C8102E"), colors.HexColor("#6B6F76")
SEV_COL = {"critical": colors.HexColor("#b42318"), "high": colors.HexColor("#e8590c"),
           "medium": colors.HexColor("#d9a400"), "low": colors.HexColor("#2f9e44")}
SEV_ORDER = ["critical", "high", "medium", "low"]

CONTROLS = [
    ("ISO/IEC 27001:2022 A.5.15-5.18", "Contrôle d'accès, gestion des identités et des droits d'accès",
     "Cycle de vie JML automatisé, baseline des rôles, recertification midPoint"),
    ("ISO/IEC 27001:2022 A.8.2", "Droits d'accès privilégiés", "Détection d'escalade + révocation automatique, MFA exigé"),
    ("ISO/IEC 27001:2022 A.8.15-8.16", "Journalisation et surveillance", "Événements Keycloak -> Logstash -> Elasticsearch / Wazuh"),
    ("NIST SP 800-53 AC-2", "Account Management", "Comptes dormants suspendus, comptes orphelins/leavers désactivés"),
    ("NIST SP 800-53 AC-5 / AC-6", "Séparation des tâches / moindre privilège", "Règles SoD (midPoint + détecteur), baseline"),
    ("SOC 2 CC6.1-CC6.3", "Accès logique, provisioning et révocation", "Workflow d'approbation, deprovisioning tracé"),
]

REMEDIATION_FR = {
    "suspend_account": "Suspension du compte", "revoke_role": "Révocation du rôle", "enforce_totp": "MFA imposé (TOTP)",
    "disable_and_logout": "Désactivation + révocation des sessions", "notify_only": "Notification SOC (manuel)",
}


def _ts(t, fmt="%Y-%m-%d %H:%M"):
    return dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime(fmt) if t else "-"


def _fmt_dur(sec):
    if sec is None:
        return "n/a"
    return f"{sec/3600:.1f} h" if sec >= 3600 else f"{max(sec,1)/60:.0f} min"


def _styles():
    ss = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=ss["Title"], textColor=NAVY, fontSize=26, leading=30, alignment=0),
        "sub": ParagraphStyle("s", parent=ss["Normal"], textColor=GREY, fontSize=12),
        "h1": ParagraphStyle("h1", parent=ss["Heading1"], textColor=NAVY, fontSize=16, spaceBefore=14, spaceAfter=6),
        "h2": ParagraphStyle("h2", parent=ss["Heading2"], textColor=TEAL, fontSize=12, spaceBefore=8, spaceAfter=4),
        "p": ParagraphStyle("p", parent=ss["BodyText"], fontSize=9.5, leading=13),
        "small": ParagraphStyle("sm", parent=ss["BodyText"], fontSize=8, leading=10, textColor=GREY),
        "cell": ParagraphStyle("c", parent=ss["BodyText"], fontSize=8, leading=10),
    }


def _table(data, widths, header=True, zebra=True):
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    st = [("FONTSIZE", (0, 0), (-1, -1), 8), ("VALIGN", (0, 0), (-1, -1), "TOP"),
          ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cfd8e0")),
          ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4)]
    if header:
        st += [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
               ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold")]
    if zebra:
        st += [("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f6f9")])]
    t.setStyle(TableStyle(st))
    return t


def _bar_chart(counts):
    d = Drawing(240, 150)
    bc = VerticalBarChart()
    bc.x, bc.y, bc.width, bc.height = 30, 25, 190, 105
    bc.data = [[counts.get(s, 0) for s in SEV_ORDER]]
    bc.categoryAxis.categoryNames = [s.capitalize() for s in SEV_ORDER]
    bc.categoryAxis.labels.fontSize = 8
    bc.valueAxis.valueMin = 0
    bc.valueAxis.valueMax = max(max(bc.data[0]), 1) + 1
    bc.valueAxis.valueStep = 1 if bc.valueAxis.valueMax <= 10 else None
    bc.valueAxis.labels.fontSize = 8
    for i, s in enumerate(SEV_ORDER):
        bc.bars[(0, i)].fillColor = SEV_COL[s]
    bc.barWidth = 18
    d.add(bc)
    d.add(String(30, 138, "Findings ouverts par sévérité", fontSize=9, fillColor=NAVY))
    return d


def _pie_chart(by_type):
    d = Drawing(260, 150)
    d.add(String(5, 138, "Répartition par type", fontSize=9, fillColor=NAVY))
    if not by_type:
        d.add(String(60, 70, "Aucun finding ouvert", fontSize=9, fillColor=GREY))
        return d
    p = Pie()
    p.x, p.y, p.width, p.height = 10, 20, 100, 100
    p.data = list(by_type.values())
    p.labels = None
    palette = [NAVY, TEAL, SEV_COL["high"], SEV_COL["medium"], SEV_COL["critical"], colors.HexColor("#7048e8"), SEV_COL["low"], GREY]
    for i in range(len(p.data)):
        p.slices[i].fillColor = palette[i % len(palette)]
    d.add(p)
    y = 118
    for i, (k, v) in enumerate(by_type.items()):
        d.add(String(125, y, f"{k} ({v})", fontSize=7.5, fillColor=palette[i % len(palette)]))
        y -= 11
    return d


def build_report(store, kpis, path, policy=None, title="Rapport d'audit IAM - Identity Fabric"):
    S = _styles()
    now = time.time()
    last = store.last_scan() or {"summary": {}, "ts": None}
    realms = last["summary"].get("realms", {})
    findings = store.findings(limit=1000)
    open_f = [f for f in findings if f["status"] in ("open", "pending_manual")]
    fixed = [f for f in findings if f["status"] in ("remediated", "resolved")]
    rems = store.remediations(300)
    life = store.lifecycle(300, since=now - 30 * 86400)

    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=1.8 * cm, rightMargin=1.8 * cm,
                            topMargin=1.8 * cm, bottomMargin=1.8 * cm, title=title, author="iam-automation")
    el = []

    # ---- couverture
    el += [Spacer(1, 4 * cm), Paragraph(title, S["title"]), Spacer(1, 0.4 * cm),
           Paragraph("Audit automatisé : identités, privilèges, comptes dormants, cycle de vie et remédiations", S["sub"]),
           Spacer(1, 1.2 * cm),
           _table([["Généré le", _ts(now, "%Y-%m-%d %H:%M UTC")],
                   ["Dernier scan", _ts(last["ts"])],
                   ["Périmètre", ", ".join(realms) or "-"],
                   ["Mode de remédiation", kpis.get("mode", "-")],
                   ["Sources", "Keycloak (Admin API + events), OpenLDAP, moteur de cycle de vie, midPoint (gouvernance)"]],
                  [4 * cm, 12.4 * cm], header=False),
           PageBreak()]

    # ---- synthèse
    sev = kpis["open_by_severity"]
    el += [Paragraph("1. Synthèse exécutive", S["h1"])]
    verdict = ("Posture CRITIQUE : des escalades de privilèges non résolues nécessitent une action immédiate." if sev.get("critical")
               else "Posture à surveiller : des écarts de sévérité élevée sont ouverts." if sev.get("high")
               else "Posture satisfaisante : aucun écart critique ou élevé ouvert.")
    el += [Paragraph(verdict, S["p"]), Spacer(1, 6)]
    kp = [["Identités", "Désactivées", "Comptes privilégiés", "Findings ouverts", "Remédiations 24 h", "MTTR"],
          [kpis["identities"], kpis["disabled"], kpis["privileged"], kpis["open_total"], kpis["remediations_24h"], _fmt_dur(kpis["mttr_seconds"])]]
    t = _table(kp, [2.7 * cm] * 6)
    t.setStyle(TableStyle([("FONTSIZE", (0, 1), (-1, 1), 14), ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                           ("ALIGN", (0, 0), (-1, -1), "CENTER")]))
    el += [t, Spacer(1, 10)]
    ch = Table([[_bar_chart(sev), _pie_chart(kpis["open_by_type"])]], colWidths=[8.4 * cm, 8.6 * cm])
    el += [ch]

    # ---- inventaire
    el += [Paragraph("2. Inventaire des identités", S["h1"]),
           Paragraph("État constaté au moment du dernier scan (avant remédiation automatique).", S["small"])]
    rows = [["Realm", "Identités", "Actives", "Désactivées", "Privilégiées"]]
    for r, v in realms.items():
        rows.append([r, v["users"], v["enabled"], v["disabled"], len(v["privileged"])])
    el += [_table(rows if len(rows) > 1 else rows + [["-", "-", "-", "-", "-"]], [5 * cm, 3 * cm, 3 * cm, 3 * cm, 3 * cm])]
    el += [Paragraph("Comptes à privilèges", S["h2"])]
    prow = [["Realm", "Compte", "Rôles privilégiés", "Dans la baseline ?"]]
    baseline = (policy or {}).get("baseline", {})
    for r, v in realms.items():
        for p in v["privileged"]:
            ok = all(p["user"] in baseline.get(role, []) for role in p["roles"])
            prow.append([r, p["user"], ", ".join(p["roles"]), "oui" if ok else "NON"])
    el += [_table(prow if len(prow) > 1 else prow + [["-", "-", "-", "-"]], [3.5 * cm, 4.5 * cm, 5.5 * cm, 3.5 * cm])]

    # ---- findings ouverts
    el += [Paragraph("3. Findings ouverts", S["h1"])]
    if not open_f:
        el += [Paragraph("Aucun finding ouvert.", S["p"])]
    else:
        rows = [["Sév.", "Type", "Realm", "Sujet", "Description", "Depuis"]]
        for f in open_f[:60]:
            rows.append([Paragraph(f"<b>{f['severity'].upper()}</b>", S["cell"]), Paragraph(f["type"], S["cell"]), f["realm"],
                         Paragraph(str(f["subject"]), S["cell"]), Paragraph(f["title"], S["cell"]), _ts(f["first_seen"], "%m-%d %H:%M")])
        t = _table(rows, [1.4 * cm, 4.2 * cm, 1.9 * cm, 2.4 * cm, 5.6 * cm, 1.9 * cm])
        for i, f in enumerate(open_f[:60], start=1):
            t.setStyle(TableStyle([("TEXTCOLOR", (0, i), (0, i), SEV_COL.get(f["severity"], GREY))]))
        el += [t]

    # ---- remédiations
    el += [Paragraph("4. Automatisation correctrice", S["h1"]),
           Paragraph(f"{len(fixed)} finding(s) corrigé(s) ou résolu(s) ; {sum(1 for r in rems if r['ok'])} action(s) automatique(s) réussie(s).", S["p"])]
    rows = [["Date (UTC)", "Action", "Cible", "Résultat", "Mode"]]
    for r in rems[:40]:
        rows.append([_ts(r["ts"]), Paragraph(REMEDIATION_FR.get(r["action"], r["action"]), S["cell"]), Paragraph(str(r["target"]), S["cell"]),
                     Paragraph(r["result"], S["cell"]), r["mode"]])
    el += [_table(rows if len(rows) > 1 else rows + [["-"] * 5], [2.9 * cm, 3.4 * cm, 2.6 * cm, 6.5 * cm, 1.9 * cm])]

    # ---- cycle de vie
    el += [Paragraph("5. Cycle de vie des identités (30 derniers jours)", S["h1"])]
    counts = {}
    for e in life:
        counts[e["event"]] = counts.get(e["event"], 0) + 1
    el += [Paragraph(" · ".join(f"{k}: {v}" for k, v in sorted(counts.items())) or "Aucun événement.", S["p"])]
    rows = [["Date (UTC)", "Compte", "Événement", "Acteur", "Détail"]]
    for e in life[:40]:
        d = ", ".join(f"{k}={v}" for k, v in (e["detail"] or {}).items() if v not in ("", [], {}, None))
        rows.append([_ts(e["ts"]), e["uid"], e["event"], Paragraph(str(e["actor"]), S["cell"]), Paragraph(d[:140], S["cell"])])
    el += [_table(rows if len(rows) > 1 else rows + [["-"] * 5], [2.9 * cm, 2.8 * cm, 2.6 * cm, 2.6 * cm, 6.4 * cm])]

    reqs = store.requests(50)
    if reqs:
        el += [Paragraph("Demandes d'accès", S["h2"])]
        rows = [["Date", "Compte", "Rôle", "Demandeur", "Statut", "Approbateur"]]
        for r in reqs[:25]:
            rows.append([_ts(r["ts"]), r["uid"], r["role"], r["requester"], r["status"], r["approver"] or "-"])
        el += [_table(rows, [2.9 * cm, 3 * cm, 2.6 * cm, 2.8 * cm, 2.9 * cm, 2.8 * cm])]

    # ---- conformité
    el += [Paragraph("6. Correspondance avec les référentiels", S["h1"])]
    rows = [["Référentiel / contrôle", "Objectif", "Mécanisme mis en œuvre"]] + \
           [[Paragraph(a, S["cell"]), Paragraph(b, S["cell"]), Paragraph(c, S["cell"])] for a, b, c in CONTROLS]
    el += [_table(rows, [4.6 * cm, 5.6 * cm, 6.8 * cm])]

    # ---- recommandations
    recs = []
    if sev.get("critical"):
        recs.append("Traiter immédiatement les escalades de privilèges (voir playbook IR-02) et revoir les administrateurs ayant accordé les rôles.")
    if any(f["type"] == "DORMANT_ACCOUNT" for f in open_f):
        recs.append("Confirmer la suspension des comptes dormants avec les managers ; supprimer après la période de rétention.")
    if any(f["type"] == "MFA_MISSING_PRIVILEGED" for f in open_f):
        recs.append("Faire enrôler le TOTP aux comptes privilégiés (action requise déjà posée).")
    if kpis.get("errors"):
        recs.append("Corriger les erreurs de collecte du dernier scan : " + "; ".join(kpis["errors"][:3]))
    recs += ["Planifier la campagne de recertification trimestrielle midPoint des accès privilégiés.",
             "Production : remplacer les secrets de laboratoire, activer TLS partout et la validation des signatures SAML."]
    el += [Paragraph("7. Recommandations", S["h1"])] + [Paragraph(f"• {r}", S["p"]) for r in recs]

    def footer(canvas, d):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(GREY)
        canvas.drawString(1.8 * cm, 1.0 * cm, f"{title} - confidentiel")
        canvas.drawRightString(A4[0] - 1.8 * cm, 1.0 * cm, f"Page {d.page}")
        canvas.restoreState()

    doc.build(el, onFirstPage=footer, onLaterPages=footer)
    return str(path)
