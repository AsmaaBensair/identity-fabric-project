# Architecture « Identity Fabric »

> Écosystème IAM complet à la manière d'Okta / Entra ID : **IAM** (employés) + **CIAM** (clients) + **IGA** (gouvernance & provisioning) + **Fédération** multi-tenant (OIDC / SAML) + **détection & remédiation** (ELK, Wazuh, automatisation).

## 1. Vue d'ensemble

```mermaid
flowchart LR
  subgraph Users["Utilisateurs"]
    EMP[Employés]
    CUS[Clients]
    TEN[Utilisateurs de tenants partenaires]
  end

  subgraph Apps["Applications (SP / RP)"]
    WEB["portal-web (OIDC + PKCE)"]
    API["portal-api (bearer)"]
    SAMLSP["hr-app (SAML 2.0)"]
    CWEB["customer-web (OIDC + PKCE)"]
  end

  subgraph KC["Keycloak 24 (Postgres)"]
    WF["Realm workforce<br/>(hub IAM + broker)"]
    CU["Realm customers<br/>(CIAM)"]
    ACME["Realm tenant-acme<br/>IdP OIDC"]
    GLX["Realm tenant-globex<br/>IdP SAML"]
  end

  subgraph IGA["Gouvernance"]
    MP["midPoint 4.8<br/>rôles, SoD, certification,<br/>réconciliation"]
    JML["iam-automation<br/>moteur JML + HR feed"]
  end

  LDAP[(OpenLDAP<br/>dc=fabric,dc=local)]
  MH[MailHog<br/>SMTP]

  subgraph SIEM["Observabilité & sécurité"]
    LS[Logstash]
    ES[(Elasticsearch)]
    KB[Kibana]
    WZ[Wazuh manager]
    AUTO["iam-automation<br/>détecteurs + remédiation<br/>dashboard + PDF"]
  end

  EMP --> WEB & SAMLSP
  CUS --> CWEB
  TEN -->|"OIDC / SAML"| WF
  WEB & API & SAMLSP --> WF
  CWEB --> CU
  WF <-->|"brokering OIDC"| ACME
  WF <-->|"brokering SAML"| GLX
  WF -->|"User Federation + role mapper"| LDAP
  CU -.->|"verify e-mail / reset"| MH
  MP -->|"provisioning ConnId"| LDAP
  JML -->|"LDAP + Admin API"| LDAP
  JML --> WF
  KC -->|"JSON log (events + admin events)"| LS
  KC -->|"JSON log"| WZ
  WZ -->|"alerts.json"| LS
  LS --> ES --> KB
  AUTO -->|"Admin API (service account)"| KC
  AUTO --> LDAP
  AUTO -->|"audit / findings"| ES
  AUTO -->|"alertes SOC"| MH
```

## 2. Composants et responsabilités

| Composant | Rôle | Port hôte |
|---|---|---|
| **Keycloak** (`workforce`) | IdP central employés : SSO OIDC/SAML, User Federation LDAP, mappage rôles/claims, **broker** vers les tenants | 8080 |
| Keycloak (`customers`) | **CIAM** : self-registration, vérification e-mail, reset password, politique mot de passe forte, TOTP, IdP social (Google désactivé) | 8080 |
| Keycloak (`tenant-acme`, `tenant-globex`) | IdP amont simulant deux organisations clientes (OIDC / SAML) | 8080 |
| **OpenLDAP** | Annuaire : `ou=people` (inetOrgPerson) + `ou=groups` (groupOfNames). Les groupes = rôles | 389 |
| phpLDAPadmin | Console LDAP | 8081 |
| **midPoint** | IGA : catalogue de rôles, birthright, règles SoD, réconciliation planifiée, recertification des accès privilégiés | 8180 |
| **iam-automation** | Moteur JML (Joiner/Mover/Leaver), flux RH CSV, workflow d'approbation, détecteurs, remédiation automatique, **dashboard**, **rapport PDF** | 8000 |
| **Elasticsearch / Logstash / Kibana** | Collecte et recherche des événements Keycloak, alertes Wazuh, audit de l'automatisation | 9200 / 5601 |
| **Wazuh manager** (profil `wazuh`) | Règles de détection IAM (brute force, rôles, MFA, impersonation) | 1514 / 55000 |
| MailHog | SMTP de laboratoire (e-mails CIAM + alertes SOC) | 8025 |

## 3. Fédération multi-tenant (Identity Brokering)

```mermaid
sequenceDiagram
  autonumber
  actor U as alice.acme
  participant App as portal-web
  participant Hub as Keycloak workforce (hub)
  participant IdP as Keycloak tenant-acme (OIDC)
  U->>App: accès
  App->>Hub: /auth (code + PKCE)
  Hub->>U: page de login → choix « ACME Corp (OIDC) »
  U->>IdP: authentification chez son IdP d'entreprise
  IdP-->>Hub: code → id_token {roles:[acme-admin], department}
  Hub->>Hub: IdP mappers : acme-admin → tenant-admin, tenant=acme, department
  Hub-->>App: token hub {roles:[tenant-admin], tenant:"acme", department}
```

* **Tenant ACME → OIDC** (`acme-oidc`) ; **Tenant Globex → SAML 2.0** (`globex-saml`, assertion avec attribut `Role`).
* Un nouveau tenant = un IdP + 3-4 *IdP mappers* (voir §7 « Onboarding d'un tenant »).
* Les attributs `tenant` et `department` sont forcés à chaque connexion (`syncMode: FORCE`), le rôle de tenant est dérivé des claims amont.

### Mappage automatique des rôles et claims

| Source | Valeur source | → Hub (`workforce`) |
|---|---|---|
| LDAP groupe `cn=it-admin` | membre | rôle realm `it-admin` (role-ldap-mapper, READ_ONLY) |
| LDAP `departmentNumber` / `businessCategory` / `employeeType` | attribut | attributs `department` / `tenant` / `employeeType` |
| OIDC ACME : claim `roles` = `acme-admin` | claim | rôle `tenant-admin` + `tenant=acme` |
| OIDC ACME : claim `roles` = `acme-user` | claim | rôle `tenant-user` |
| SAML Globex : attribut `Role` = `globex-admin` | assertion | rôle `tenant-admin` + `tenant=globex` |

Claims émis vers les applications (OIDC, client `portal-web`) :

| Claim | Origine |
|---|---|
| `roles` | rôles realm effectifs (LDAP + brokering) |
| `department`, `tenant` | attributs utilisateur |
| `account_status` | `employeeType` (active / suspended …) |
| `aud` = `portal-api` | audience mapper |

SAML (`urn:fabric:sp:hr-app`) : attributs `Role`, `email`, `firstName`, `lastName`, `department`, `tenant`.

## 4. Cycle de vie des identités (JML)

```mermaid
stateDiagram-v2
  [*] --> ACTIVE: create (HR feed / API / CLI)
  ACTIVE --> ACTIVE: modify (mover : recalcul birthright)
  ACTIVE --> SUSPENDED: suspend (leaver, dormant, incident)
  SUSPENDED --> ACTIVE: reactivate (restaure les groupes retirés)
  SUSPENDED --> DELETED: delete (après rétention 30 j)
  ACTIVE --> DELETED: delete --force
  DELETED --> [*]
```

| Étape | Cibles mises à jour | Trace |
|---|---|---|
| **Création** | LDAP (compte + groupes birthright par département) → import Keycloak, `UPDATE_PASSWORD` obligatoire | `lifecycle` + audit ELK |
| **Modification** | LDAP + Keycloak ; si changement de département : retrait/ajout des groupes birthright (mover) | idem |
| **Suspension** | `employeeType=suspended` (LDAP), utilisateur Keycloak désactivé, **sessions révoquées**, groupes retirés si départ | idem |
| **Suppression** | retrait des groupes, suppression LDAP + Keycloak ; tombstone conservé en base d'audit | idem |
| **Purge** | job quotidien : suspendus depuis > `retention_days` | idem |

**Accès à privilèges** : `request_access` → contrôle **SoD** → approbation obligatoire (le demandeur ne peut pas s'auto-approuver) → ajout au groupe LDAP.

**Deux voies de provisioning, un seul annuaire** : *midPoint* est le plan de gouvernance (UI, rôles, SoD, certification, réconciliation) ; le moteur `iam-automation` assure l'automatisation scriptable (flux RH, remédiations, démonstrations). Les deux écrivent dans les mêmes groupes LDAP ; Keycloak lit toujours LDAP.

## 5. Détection et automatisation correctrice

```mermaid
flowchart LR
  KCAPI[Keycloak Admin API<br/>users, rôles, events] --> D
  LDAPD[(LDAP)] --> D
  D{{Détecteurs}} --> F[(Findings SQLite)]
  F --> R{Politique<br/>remediation.auto}
  R -->|enforce| ACT[Actions : suspend / revoke / enforce TOTP / disable]
  R -->|dry-run ou notify_only| NOTIF[Notification SOC]
  ACT --> AUD[Audit ELK + journal remédiations]
  F --> DASH[Dashboard + PDF]
```

| Finding | Détection | Sévérité | Remédiation automatique |
|---|---|---|---|
| `DORMANT_ACCOUNT` | aucun `LOGIN` depuis 90 j et compte plus ancien que 90 j | medium (high si privilégié) | **suspension** (LDAP + Keycloak + sessions) |
| `PRIVILEGE_ESCALATION` | rôle privilégié détenu hors **baseline** (`policy.yaml`) ; acteur retrouvé via admin-events | critical | **révocation** du rôle (mapping KC + groupe LDAP) + logout |
| `MFA_MISSING_PRIVILEGED` | privilégié sans credential OTP | high | `CONFIGURE_TOTP` obligatoire |
| `SOD_VIOLATION` | cumul de rôles incompatibles | high | notification (décision humaine) |
| `LEAVER_STILL_ACTIVE` | LDAP `suspended/terminated` mais actif dans Keycloak | high | désactivation + logout |
| `ORPHAN_ACCOUNT` | compte fédéré dont l'entrée LDAP n'existe plus | high | désactivation + logout |
| `BRUTE_FORCE` / `PASSWORD_SPRAY` | ≥ 10 échecs / IP, ou ≥ 5 comptes ciblés | high | notification SOC |

Garde-fous : `REMEDIATION_MODE=dry-run`, comptes **break-glass** jamais modifiés, chaque action tracée et réversible, findings résolus automatiquement quand la condition disparaît, **re-remédiation** si la condition réapparaît.

## 6. Journalisation et audit

```
Keycloak ──(JSON file log: org.keycloak.events)──► Logstash ──► ES iam-keycloak-*
        └─────────────────────────────────────────► Wazuh (règles 1001xx) ─► alerts.json ─► Logstash ─► ES iam-wazuh-*
iam-automation ──(findings, remédiations, JML, scans)──► ES iam-audit-*, iam-findings-*
```

Kibana : data views créées automatiquement (`IAM - Keycloak events`, `IAM - Wazuh alerts`, `IAM - Automation audit`, `IAM - Findings`). Requêtes utiles :

* Échecs de login : `event.action : "LOGIN_ERROR"`
* Attribution de rôles : `event.action : "CREATE_REALM_ROLE_MAPPING"`
* Remédiations : `kind : "remediation" and ok : true`

## 7. Sécurité de la plateforme

| Sujet | Mesure dans le lab | À durcir en production |
|---|---|---|
| Compte d'automatisation | **service account par realm**, rôles `realm-management` minimaux (pas d'admin master) | rotation du secret, secrets manager |
| Brute force | `bruteForceProtected`, 5 échecs → verrouillage progressif | + WAF / rate-limit |
| Mots de passe | politiques `length/digits/notUsername` (+ historique et spéciaux pour CIAM) | + liste de mots de passe compromis |
| MFA | TOTP disponible, **exigé** pour les privilégiés par la remédiation | WebAuthn / passkeys |
| Transport | HTTP (lab) | **TLS partout**, `sslRequired=external`, LDAPS |
| SAML | signature désactivée côté SP-broker (lab) | `validateSignature=true` + import métadonnées IdP |
| LDAP | mots de passe en SSHA | ppolicy overlay, comptes de service dédiés |
| Dashboard | sans auth (lab) ; `DASHBOARD_TOKEN` protège les POST | reverse-proxy + SSO OIDC |
| Secrets | `.env` | Vault / Docker secrets |

### Onboarding d'un tenant (procédure)
1. Créer l'IdP (OIDC ou SAML) dans `workforce` → *Identity providers* (ou dupliquer un bloc de `keycloak/tools/gen_realms.py`).
2. Ajouter les *mappers* : `hardcoded-attribute` (`tenant=<nom>`), mapping des rôles amont → `tenant-admin` / `tenant-user`, attribut `department`.
3. Si le tenant doit être gouverné : créer l'`org` midPoint correspondante.
4. Tester via `http://localhost:8080/realms/workforce/account` → bouton du tenant.

## 8. Arborescence

```
identity-fabric/
├── docker-compose.yml            # toute la pile
├── .env                          # secrets de lab
├── keycloak/
│   ├── realms/*.json             # realms importés au démarrage
│   └── tools/gen_realms.py       # générateur des realms (source lisible)
├── ldap/custom/01-fabric.ldif    # annuaire initial
├── midpoint/post-initial-objects # ressource LDAP, rôles/SoD, orgs, tâches, certification
├── monitoring/                   # pipeline Logstash, règles + conf Wazuh
├── iam-automation/               # moteur Python (détecteurs, JML, dashboard, PDF) + tests
├── docs/                         # architecture, playbook
├── scripts/                      # démos et smoke tests
└── reports/                      # PDF générés
```

## Applications métier : portal-web et portal-api

Deux applications réelles illustrent l'usage de l'Identity Fabric par des applications (dossier `apps/`).

| | portal-web (port 3000) | portal-api (port 8100) |
|---|---|---|
| Rôle dans Keycloak | client OIDC public, Authorization Code + PKCE (S256) | client `bearer-only` : ne gère aucun login |
| Fonction | portail employés et partenaires (Flask, sessions côté serveur) | API REST métier (Flask) |
| Sécurité | CSRF, cookies HttpOnly/SameSite, CSP sans `unsafe-inline`, jetons jamais envoyés au navigateur (modèle BFF), rafraîchissement automatique, déconnexion avec `id_token_hint` | jeton RS256 vérifié (JWKS), `iss`, `aud=portal-api`, compte non suspendu, RBAC par rôle, isolation par tenant, journal d'accès |

Flux : le navigateur parle à portal-web ; portal-web obtient les jetons auprès du hub (Keycloak, realm `workforce`), puis appelle portal-api avec `Authorization: Bearer`. L'API ne fait confiance qu'au jeton : rôles issus du claim `roles`, tenant issu du claim `tenant` (posé par le hub pour les comptes LDAP et fédérés). Un admin de tenant partenaire n'est jamais « interne » : il ne voit que son tenant et n'accède ni aux factures ni au journal d'accès.

| Endpoint | Règle |
|---|---|
| `GET /api/v1/me`, `/announcements` | tout compte authentifié |
| `GET /api/v1/projects` | filtré par tenant ; managers et admins internes voient tous les tenants |
| `POST /api/v1/projects` | `tenant-admin`, `managers`, `it-admin`, `iam-admin` ; créé toujours dans le tenant de l'appelant |
| `GET /api/v1/finance/invoices` | `finance-user` + tenant interne |
| `GET /api/v1/admin/access-log` | `it-admin` ou `iam-admin` + tenant interne |

URL publique unique : `http://localhost:8080` (émetteur des jetons) ; le back-channel (JWKS, token) passe par `http://keycloak:8080` grâce à `KC_HOSTNAME_STRICT_BACKCHANNEL=false`.
