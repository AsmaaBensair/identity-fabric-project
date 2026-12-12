# Playbook d'incidents IAM

Périmètre : Keycloak (workforce / customers / tenants), OpenLDAP, midPoint, moteur `iam-automation`.
Chaque playbook suit : **Détecter → Qualifier → Contenir → Éradiquer → Récupérer → Retour d'expérience**.

**Sévérités** : P1 critique (impact immédiat, 15 min) · P2 élevé (1 h) · P3 moyen (1 jour ouvré) · P4 faible (planifié).
**Rôles** : *Analyste SOC* (N1), *Ingénieur IAM* (N2), *RSSI* (décision), *Responsable métier* (validation d'accès).
**Preuves** : exporter avant toute action destructive — événements Keycloak (Kibana `iam-keycloak-*`), `iam-audit-*`, dump du finding (`/api/findings`), rapport PDF (`/report.pdf`).

| ID | Incident | Sévérité | Finding / règle Wazuh | Automatisation |
|---|---|---|---|---|
| IR-01 | Compte dormant | P3 (P2 si privilégié) | `DORMANT_ACCOUNT` | suspension auto |
| IR-02 | Escalade de privilèges | **P1** | `PRIVILEGE_ESCALATION`, Wazuh 100110/100111 | révocation auto |
| IR-03 | Brute force / password spraying | P2 | `BRUTE_FORCE`, `PASSWORD_SPRAY`, Wazuh 100101/100102/100103 | notification |
| IR-04 | Départ non propagé / compte orphelin | P2 | `LEAVER_STILL_ACTIVE`, `ORPHAN_ACCOUNT` | désactivation auto |
| IR-05 | Privilégié sans MFA / MFA supprimé | P2 | `MFA_MISSING_PRIVILEGED`, Wazuh 100113 | TOTP imposé |
| IR-06 | Violation SoD | P3 | `SOD_VIOLATION` | notification |
| IR-07 | Compromission d'un IdP de tenant (fédération) | **P1** | Wazuh 100120 + anomalies `IDENTITY_PROVIDER_LOGIN` | manuel |
| IR-08 | Vol de token / session | P1 | impersonation (Wazuh 100114), connexions atypiques | manuel + logout |
| IR-09 | Suppression massive / sabotage d'identités | P1 | Wazuh 100112 en rafale | manuel |
| IR-10 | Indisponibilité LDAP / Keycloak / divergence | P2 | erreurs de collecte du dashboard | manuel |

---

## IR-01 — Compte dormant
**Détecter** : finding `DORMANT_ACCOUNT` (aucun `LOGIN` depuis 90 j). Dashboard › *Alertes*.
**Qualifier** : compte de service légitime (préfixe exempté) ? absence prolongée (congé) ? compte privilégié ?
**Contenir** : *automatique* — `suspend_account` (LDAP `employeeType=suspended`, Keycloak désactivé, sessions révoquées). Manuel : `python -m app.main lifecycle suspend <uid> --reason dormant`.
**Éradiquer** : confirmer avec le manager ; si départ confirmé → `lifecycle suspend --strip-access` puis suppression après rétention (30 j, job `purge`).
**Récupérer** : retour de l'utilisateur → `lifecycle reactivate <uid>` (groupes restaurés) + reset mot de passe.
**REX** : le compte aurait-il dû être traité par le flux RH ? Ajuster `dormant.days`.

## IR-02 — Escalade de privilèges (P1)
**Détecter** : `PRIVILEGE_ESCALATION` (rôle `it-admin`/`iam-admin` hors baseline) ; Wazuh 100110.
**Qualifier** (≤ 15 min) : lire `detail.granted_via` (admin, IP) ; consulter Kibana `event.action:"CREATE_REALM_ROLE_MAPPING"` ; l'octroi est-il couvert par une demande approuvée (`/api/requests`) ? Si oui → mettre à jour `baseline` (changement légitime).
**Contenir** : *automatique* — révocation du mapping Keycloak **et** du groupe LDAP + logout. Vérifier que l'action est `ok` dans *Automatisation correctrice*. Si l'auteur de l'octroi est lui-même suspect : désactiver son compte et révoquer ses sessions.
**Éradiquer** : identifier le vecteur (compte admin compromis, accès direct LDAP, ACL trop larges) ; rotation des secrets/mots de passe des admins impliqués ; revue des 7 derniers jours d'admin-events.
**Récupérer** : réattribuer via le workflow (demande → SoD → approbation) si besoin légitime.
**REX** : réduire le nombre d'admins, imposer MFA, planifier la recertification midPoint.

## IR-03 — Brute force / password spraying
**Détecter** : `BRUTE_FORCE` (≥ 10 échecs/IP/10 min) ou `PASSWORD_SPRAY` (≥ 5 comptes/IP) ; Wazuh 100102 ; verrouillages 100103.
**Qualifier** : IP interne (scanner, appli mal configurée) ou externe ? un `LOGIN` réussi suit-il les échecs ? (Kibana : `source.ip:<ip> and event.action:LOGIN`).
**Contenir** : bloquer l'IP au pare-feu/WAF ; si un succès suit → traiter comme compromission : désactiver le compte, révoquer sessions, imposer reset + TOTP.
**Éradiquer** : forcer la réinitialisation des comptes ciblés avec succès ; vérifier la politique de mot de passe.
**Récupérer** : lever les verrouillages (`Users › Credentials`), surveiller 48 h.
**REX** : abaisser `failureFactor`, ajouter captcha / MFA sur le realm `customers`.

## IR-04 — Départ non propagé / compte orphelin
**Détecter** : `LEAVER_STILL_ACTIVE` (LDAP suspendu mais Keycloak actif), `ORPHAN_ACCOUNT` (entrée LDAP supprimée).
**Contenir** : *automatique* — désactivation + logout. Vérifier les tokens longue durée / refresh tokens (la révocation des sessions les invalide).
**Éradiquer** : chercher les accès hors fédération (clés API, comptes locaux d'applications) ; passer par `lifecycle suspend --strip-access`.
**Récupérer** : suppression après rétention (`lifecycle purge`).
**REX** : pourquoi la synchro RH n'a-t-elle pas fonctionné ? Vérifier `hr_feed.csv` / tâche de réconciliation midPoint.

## IR-05 — Privilégié sans MFA / MFA supprimé
**Détecter** : `MFA_MISSING_PRIVILEGED` ; Wazuh 100113 (`REMOVE_TOTP`).
**Qualifier** : suppression volontaire par l'utilisateur ou par un administrateur (admin-event `DELETE` credential) ?
**Contenir** : *automatique* — `CONFIGURE_TOTP` obligatoire. Si suppression par un tiers → traiter comme IR-02 / IR-08.
**Récupérer** : l'utilisateur enrôle son TOTP ; le finding se résout au scan suivant.

## IR-06 — Violation de séparation des tâches
**Détecter** : `SOD_VIOLATION` (ex. `finance-user` + `it-admin`). midPoint bloque aussi à l'affectation (politique `exclusion`).
**Qualifier** : accès historique ou contournement (écriture LDAP directe) ?
**Contenir** : pas d'action automatique. Le responsable métier choisit le rôle à retirer ; `lifecycle`/LDAP pour l'appliquer.
**REX** : ajouter la règle manquante dans `policy.yaml` et dans le rôle midPoint.

## IR-07 — Compromission d'un IdP de tenant (fédération)
**Signaux** : pic d'`IDENTITY_PROVIDER_FIRST_LOGIN`, utilisateurs créés avec `tenant-admin` inattendus, connexions depuis des IP/pays inhabituels pour un tenant.
**Contenir** : **désactiver l'IdP** concerné dans `workforce` (Identity providers › Enabled = off) ; désactiver les utilisateurs liés (`tenant=<nom>`) ; révoquer leurs sessions.
**Éradiquer** : faire tourner le secret client (`HUB_BROKER_SECRET`) / certificats SAML ; demander au tenant son rapport d'incident ; revoir les mappers (`syncMode=FORCE` pour que les rôles amont ne persistent pas).
**Récupérer** : réactiver après confirmation du tenant ; imposer MFA côté hub pour `tenant-admin`.

## IR-08 — Vol de token / session / usage abusif d'impersonation
**Détecter** : Wazuh 100114 (`IMPERSONATE`), sessions simultanées depuis des zones distinctes.
**Contenir** : `POST /users/{id}/logout` (ou dashboard › remédier) ; réduire `accessTokenLifespan` ; révoquer les sessions offline du client concerné.
**Éradiquer** : identifier l'application source (XSS, poste compromis) ; rotation des secrets clients.

## IR-09 — Suppression massive d'identités
**Détecter** : rafale de Wazuh 100112 / événements `lifecycle: deleted`.
**Contenir** : stopper `iam-automation` (`docker compose stop iam-automation`) et les tâches midPoint ; vérifier le flux RH (CSV corrompu ?).
**Récupérer** : restaurer LDAP depuis sauvegarde (`ldap-data`) ; les identités *suspendues* sont restaurables via `reactivate` — d'où la **rétention de 30 jours** avant suppression.

## IR-10 — Indisponibilité / divergence des composants
**Détecter** : bannière rouge « Erreurs de collecte » du dashboard, healthchecks Docker.
**Actions** : `docker compose ps` / `logs <service>` ; si LDAP KO, Keycloak continue avec les sessions/credentials locaux mais les rôles LDAP ne sont plus rafraîchis ; relancer puis forcer un scan (`POST /api/scan`).
**Note** : en cas d'erreur de collecte, le moteur **ne résout pas** les findings existants (pas de faux « tout va bien »).

---

## Checklist de clôture d'incident
- [ ] Preuves exportées (événements, finding, rapport PDF)
- [ ] Comptes/rôles/sessions concernés revus et corrigés
- [ ] Secrets/certificats tournés si nécessaire
- [ ] `policy.yaml` (baseline, SoD, seuils) mise à jour si besoin
- [ ] Finding résolu dans le dashboard (ou justification d'acceptation du risque)
- [ ] Retour d'expérience rédigé (cause racine, détection, délai de traitement)

## Métriques à suivre
MTTD / MTTR (dashboard), nombre de comptes dormants, nombre d'escalades, % privilégiés avec MFA, délai entre départ RH et désactivation, taux de remédiation automatique vs manuelle.
