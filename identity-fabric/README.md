# Identity Fabric — IAM + CIAM + IGA + Fédération

Lab Docker complet « à la Okta / Entra ID » :

| Brique | Techno |
|---|---|
| IAM + CIAM + Fédération OIDC/SAML multi-tenant | **Keycloak 24** (4 realms : `workforce`, `customers`, `tenant-acme`, `tenant-globex`) |
| IGA (gouvernance, rôles, SoD, certification) | **midPoint 4.8** |
| Annuaire | **OpenLDAP** |
| Logs & audit | **ELK 8.13** + **Wazuh** (profil optionnel) |
| Cycle de vie, détection, remédiation, dashboard, PDF | **iam-automation** (Python / Flask / ReportLab) |
| Applications métier (OIDC Code + PKCE, jetons Bearer, RBAC, isolation par tenant) | **portal-web** (port 3000) et **portal-api** (port 8100), dans [`apps/`](apps) |

Livrables : [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/PLAYBOOK_INCIDENTS_IAM.md`](docs/PLAYBOOK_INCIDENTS_IAM.md) · rapport PDF (`http://localhost:8000/report.pdf`, généré aussi toutes les 24 h dans `reports/`). Exemple (données de test simulées) : `docs/EXEMPLE_rapport_audit_iam.pdf`.

## Prérequis
* Docker + Docker Compose v2, **8 Go de RAM** minimum (≈ 6 Go utilisés), ports 389, 1514, 3000, 5601, 8000, 8025, 8080, 8081, 8100, 8180, 9200 libres.
* **Linux** : `sudo sysctl -w vm.max_map_count=262144` (Elasticsearch).
* **Aucune entrée `hosts` n'est nécessaire** : tout passe par `http://localhost:8080` côté navigateur (`KC_HOSTNAME_URL`), et les conteneurs se parlent par leurs noms de service.

## Démarrage (VS Code)
```bash
code identity-fabric          # extensions recommandées proposées automatiquement
docker compose up -d --build  # ou:  make up      (avec Wazuh : make up-wazuh)
docker compose ps             # attendre que keycloak soit "healthy" (~1-2 min)
```
Tâches VS Code : `Ctrl+Shift+P` → *Tasks: Run Task* (up, logs, scan, démos, rapport).

## Accès
| Service | URL | Identifiants (lab) |
|---|---|---|
| **Fabric Portal** (application réelle, SSO) | http://localhost:3000 | comptes ci-dessous ; partenaires : `alice.acme` (ACME), `alice.globex` (Globex), `bob.acme` |
| **portal-api** (API bearer-only) | http://localhost:8100 | jeton Keycloak requis (`/healthz` public) |
| **Dashboard IAM** | http://localhost:8000 | — |
| Keycloak admin | http://localhost:8080/admin | `admin` / `Adm1n-Fabric-2026` |
| Compte workforce (SSO) | http://localhost:8080/realms/workforce/account | `alice.martin`, `bob.durand`, `carol.benali`, `eve.rossi`, `frank.zahra` — `Passw0rd!2026` |
| CIAM (inscription libre) | http://localhost:8080/realms/customers/account | `customer1@example.com` — `Passw0rd!2026` |
| midPoint | http://localhost:8180/midpoint | `administrator` / `Mp-Adm1n-Fabric-2026` (sinon `Test5ecr3t`) |
| Kibana | http://localhost:5601 | — |
| MailHog (e-mails) | http://localhost:8025 | — |
| phpLDAPadmin | http://localhost:8081 | `cn=admin,dc=fabric,dc=local` / `admin_secret_change_me` |

Tous les secrets sont dans `.env` (**à changer hors laboratoire**).

## Démonstration guidée (≈ 10 min)

**1. Fédération multi-tenant** — ouvrir le portail http://localhost:3000 → *ACME Corp (OIDC)* ou *Globex Inc (SAML 2.0)* → se connecter `alice.acme` / `alice.globex` / `bob.acme` (`Passw0rd!2026`). Le mot de passe n'est saisi que chez le partenaire. Le portail affiche l'origine de l'identité, le tenant, le département et les rôles traduits par le hub (`tenant-admin`, `tenant-user`) ; *Mon profil et jeton* montre le jeton décodé. Un admin de tenant ne voit que les projets de son entreprise et ne peut pas ouvrir les factures. Dans Keycloak admin › workforce › Users, l'utilisateur a été créé avec `tenant`, `department` et ses rôles.

**1 bis. Applications et autorisations** — se connecter en `alice.martin` (Finance + manager : factures, projets de tous les tenants), puis `bob.durand` (it-admin : *Journal d'accès API*, qui trace chaque décision autoriser/refuser de portal-api). *Mes autorisations* montre, ressource par ressource, ce que l'API accepte ou refuse avec le jeton de l'utilisateur. Un jeton valide mais émis pour un autre client est refusé (`invalid_audience`).

**2. Cycle de vie complet** (`make demo-lifecycle`) : création `zoe.new` → modification (changement de département → recalcul des droits) → suspension → réactivation → suspension → suppression. Chaque étape est visible dans le dashboard (*Cycle de vie*), dans Keycloak et dans LDAP (phpLDAPadmin). Synchro RH : `make hr-sync` (crée `grace.lopez`, `hugo.moreau` depuis `iam-automation/data/hr_feed.csv`; passer un utilisateur en `terminated` dans ce CSV le suspend).

**3. Comptes dormants** : `legacy.contractor` (créé il y a 220 j) et `old.intern` (160 j) n'ont jamais ouvert de session → alertes *DORMANT_ACCOUNT* puis **suspension automatique** (visible dans *Automatisation correctrice*).

**4. Escalade de privilèges** (`make demo-escalation`) : ajoute `eve.rossi` au groupe LDAP `it-admin` (hors baseline) → alerte **CRITICAL** → **révocation automatique** du groupe + sessions révoquées (≤ 2 min, ou *Scanner maintenant*).

**5. Workflow d'approbation + SoD** (`make demo-workflow`) : demande `it-admin` pour `alice.martin` → rejet SoD (finance + IT admin) ; demande pour `frank.zahra` → *pending* → approbation depuis le dashboard.

**6. Brute force** (`make demo-bruteforce`) : 12 échecs de login → alerte `BRUTE_FORCE` + e-mail SOC dans MailHog + événements dans Kibana (`event.action : "LOGIN_ERROR"`).

**7. Rapport d'audit** : bouton *Rapport d'audit PDF* du dashboard, ou `make report` (fichier dans `reports/`).

Mode sans correction automatique : `REMEDIATION_MODE=dry-run` dans `.env` puis `docker compose up -d iam-automation`.

## CLI du moteur
```bash
docker compose exec iam-automation python -m app.main scan
docker compose exec iam-automation python -m app.main lifecycle create jdoe John Doe jdoe@fabric.local Finance
docker compose exec iam-automation python -m app.main lifecycle modify jdoe --department IT
docker compose exec iam-automation python -m app.main lifecycle suspend jdoe --strip-access
docker compose exec iam-automation python -m app.main lifecycle delete jdoe
docker compose exec iam-automation python -m app.main request bob.durand it-admin --requester bob.durand
docker compose exec iam-automation python -m app.main report -o /reports/audit.pdf
```
API REST : `GET /api/summary|findings|remediations|lifecycle|requests`, `POST /api/scan`, `POST /api/lifecycle/{create|modify|suspend|reactivate|delete|hr-sync}`, `POST /api/requests`, `POST /api/requests/{id}/decision` (`DASHBOARD_TOKEN` optionnel pour protéger les POST).

## Configuration
* **Politique IAM** (baseline des privilégiés, SoD, seuils dormants/brute-force, birthright, remédiation) : `iam-automation/config/policy.yaml` → `docker compose restart iam-automation`.
* **Realms** : `python3 keycloak/tools/gen_realms.py` régénère `keycloak/realms/*.json`. L'import ne s'applique qu'à la **première** création d'un realm ; pour repartir de zéro : `make reset`.
* **Tests sans Docker** : `make test` (moteur, `portal-api`, `portal-web`) après `pip install -r iam-automation/requirements.txt -r apps/portal-api/requirements.txt -r apps/portal-web/requirements.txt pytest`.
* **Applications** : tout se règle par variables d'environnement (voir `docker-compose.yml`, services `portal-api` et `portal-web`) ; `PORTAL_SECRET_KEY` est dans `.env`.

## Dépannage
| Symptôme | Piste |
|---|---|
| Fédération : « invalid redirect_uri » / « issuer mismatch » / page injoignable | l'URL publique de Keycloak doit être la même partout (`KC_HOSTNAME_URL` du compose = `KC_PUBLIC_URL` du générateur de realms, `http://localhost:8080` par défaut) ; régénérer (`make realms`) puis `make reset` |
| Portail : « Hub d'identité injoignable » | Keycloak pas encore `healthy` ; `docker compose logs portal-web keycloak` |
| Portail : boucle de reconnexion | `PORTAL_SECRET_KEY` absent ou modifié dans `.env` ; `docker compose up -d portal-web` |
| Realm modifié mais sans effet | l'import ne s'applique qu'à la création du realm : `make reset` |
| Elasticsearch redémarre | `vm.max_map_count` (Linux) / mémoire Docker < 8 Go |
| Dashboard : « Erreurs de collecte » | Keycloak pas encore prêt ; secret `IAM_AUTOMATION_SECRET` modifié après le 1er import → `make reset` |
| `midpoint-init` en échec | voir `docker compose logs midpoint-init` ; la commande d'init de schéma dépend de la version de l'image (4.8.x) |
| midPoint : objets non importés | `docker compose logs midpoint \| grep -i "post-initial"` ; le mot de passe LDAP de `010-resource-openldap.xml` doit égaler `LDAP_ADMIN_PASSWORD` |
| Wazuh : filebeat en erreur | normal : pas d'indexer Wazuh dans ce lab, les alertes sont lues par Logstash (`alerts.json`) |
| Aucun événement dans Kibana | `docker compose logs logstash` ; fichier `/var/log/keycloak/keycloak.log` créé par Keycloak ? |

## État de vérification (honnêteté)
* **Testé en conditions réelles (hors Docker)** : Keycloak 24.0.5 (import des 4 realms), OpenLDAP (annuaire et fédération LDAP), `portal-api` et `portal-web` sous gunicorn, avec des parcours navigateur automatisés : connexion LDAP, fédération ACME (OIDC) et Globex (SAML) avec un navigateur qui ne connaît que `localhost`, rôles et claims, isolation par tenant, création de projet, refus par l'API (rôle, tenant, audience, jeton altéré), déconnexion avec coupure du SSO. Ces essais ont corrigé quatre défauts de configuration (URL de fédération, identifiant de mapper invalide, mappers SAML manquants, CSP).
* **Tests automatisés** : moteur `iam-automation` (3), `portal-api` (14), `portal-web` (18) : `make test`.
* **Non exécuté** : le démarrage de la pile Docker complète et la construction des images, midPoint, ELK, Wazuh, PostgreSQL, et `iam-automation` contre un Keycloak réel. Points sensibles à la version : init de schéma midPoint, import des objets midPoint, règles Wazuh.

## Limites connues
* Keycloak en `start-dev` + HTTP, secrets de lab, SAML sans validation de signature : **lab uniquement**.
* Fédération LDAP en mode `UNSYNCED` : l'état « désactivé » est local à Keycloak ; la synchronisation des attributs est assurée par le moteur de cycle de vie (double écriture LDAP + Keycloak).
* Pas d'historique de login avant la mise en service : les « dormants » démo reposent sur `createdTimestamp` antidaté dans les realms importés.
