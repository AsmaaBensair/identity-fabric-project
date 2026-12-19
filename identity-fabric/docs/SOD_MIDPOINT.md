# SoD professionnelle et configuration midPoint

Version midPoint ciblée : **4.8.3** (image `evolveum/midpoint:4.8.3-alpine` du `docker-compose.yml`).

## 1. Principe

La séparation des tâches (SoD) interdit qu'une seule identité puisse réaliser toutes les étapes d'une opération sensible. Le projet l'applique en **trois couches** complémentaires :

| Couche | Rôle | Où |
|---|---|---|
| **Préventive** | Bloquer l'attribution de rôles incompatibles | midPoint : règles `exclusion` + `enforcement` |
| **Procédurale** (maker / checker) | Un rôle privilégié n'est accordé qu'après validation d'un tiers | midPoint : règle `approval` (rôle *IAM Approver*) ; `iam-automation` : `decide()` interdit l'auto-approbation |
| **Détective / corrective** | Repérer les contournements (ajout direct dans LDAP ou Keycloak) et les corriger | `iam-automation` : `SOD_VIOLATION`, `PRIVILEGE_ESCALATION` ; recertification périodique midPoint |

## 2. Matrice SoD

| Rôle A | Rôle B | Risque couvert |
|---|---|---|
| Finance User | IT Administrator | exécuter des opérations financières **et** modifier les systèmes ou effacer les traces |
| Finance User | IAM Administrator | exécuter des opérations financières **et** s'attribuer des droits |
| IT Administrator | IAM Administrator | administrer les systèmes **et** gérer les identités (auto-attribution, effacement des preuves) |

Les trois paires sont déclarées à deux endroits, qui doivent rester identiques :
- `midpoint/post-initial-objects/020-roles.xml` (blocage préventif) ;
- `iam-automation/config/policy.yaml`, clé `sod_conflicts` (détection et workflow).

## 3. Fichiers modifiés

| Fichier | Changement |
|---|---|
| `midpoint/post-initial-objects/020-roles.xml` | 3e paire SoD (IT Admin ↔ IAM Admin), règles d'approbation sur IT Admin et IAM Admin, nouveau rôle **IAM Approver**, rôles non privilégiés requestables |
| `midpoint/post-initial-objects/030-org-template-tasks.xml` | birthright par département (Finance, IT) dans le template, tâche *Recompute - all users* (manuelle), certification : périmètre limité aux détenteurs de rôles privilégiés, relecteur = manager (jamais lui-même), remédiation automatique |
| `iam-automation/config/policy.yaml` | ajout de `[it-admin, iam-admin]` dans `sod_conflicts` |
| `scripts/test-sod.ps1` | test automatique par l'API REST |

## 4. Déploiement

Les fichiers de `post-initial-objects` ne sont importés qu'à l'**initialisation** de midPoint. Sur une installation existante, importe-les par l'interface :

1. *Configuration → Import object*.
2. Charge `010-resource-openldap.xml`, puis `020-roles.xml`, puis `030-org-template-tasks.xml` (dans cet ordre).
3. Coche **Overwrite existing object**, puis *Import object*.
4. Lis le résultat objet par objet : chaque rôle, l'org, le template, les tâches et la définition de certification doivent être en `SUCCESS`.

Puis redémarre le moteur pour recharger `policy.yaml` :

```powershell
docker compose up -d --force-recreate iam-automation
```

## 5. Configuration à faire dans l'interface (une seule fois)

1. **Lancer la réconciliation** : *Server tasks → Reconciliation - OpenLDAP → Run now*. Les utilisateurs LDAP (`alice.martin`, `bob.durand`…) apparaissent dans *Users*.
2. **Donner le rôle IAM Approver** à `administrator` et à `carol.benali` : *Users → l'utilisateur → Assignments → New assignment → Role → IAM Approver → Save*. Sans approbateur, les demandes de rôles privilégiés sont rejetées.
3. **Recalculer** : *Server tasks → Recompute - all users → Run now*. Les nouvelles règles et le birthright sont alors appliqués à tous.
4. Vérifier le **mot de passe administrateur** : `.env` contient `MIDPOINT_ADMIN_PASSWORD`. Le README cite un autre mot de passe (`Mp-Adm1n-Fabric-2026`) qui n'est plus à jour.

## 6. Voir et tester dans l'interface

**Voir la configuration**
- *Roles → All roles* : 6 rôles, avec niveau de risque. Ouvre *Finance User* → onglet **Assignments** : règles `sod-finance-vs-it-admin` et `sod-finance-vs-iam-admin`. Fais de même pour *IT Administrator* et *IAM Administrator* (SoD + `approval-…`).
- *Certifications → Definitions* : *Recertification - accès privilégiés*.
- *Server tasks* : réconciliation (toutes les 30 min) et recalcul.

**Tests manuels** (*Users → un utilisateur de test → Assignments → New assignment*, puis **Preview changes** avant **Save**)

| # | Assignation | Résultat attendu |
|---|---|---|
| T1 | Employee + Finance User | accepté |
| T2 | Finance User + IT Administrator | **refusé** : violation de politique `sod-finance-vs-it-admin` |
| T3 | Finance User + IAM Administrator | **refusé** : `sod-finance-vs-iam-admin` |
| T4 | IT Administrator + IAM Administrator | **refusé** : `sod-it-admin-vs-iam-admin` |
| T5 | IT Administrator seul | non appliqué immédiatement : une **demande d'approbation** apparaît dans *Cases* ; un IAM Approver la valide dans *My work items* |

**Test automatique** : `.\scripts\test-sod.ps1` (affiche PASS / FAIL pour T1 à T5 et nettoie ses utilisateurs).

**Recertification** : *Certifications → Definitions → Recertification - accès privilégiés → Create campaign → Start campaign*. Les relecteurs traitent leurs éléments dans *My certification items* (Certify / Revoke).

## 7. Limites à connaître

- **Non testé sur une pile midPoint réelle.** Les XML sont valides (`xmllint`) et les tests de `iam-automation` passent, mais l'import dans midPoint 4.8.3 n'a pas été exécuté. Les deux éléments les plus sensibles à la syntaxe sont la règle `approval` des rôles privilégiés et les conditions Groovy du template. Si l'import d'un objet échoue, le message dit lequel, et les autres objets sont importés normalement.
- **Auto-approbation** : midPoint ne l'interdit pas par défaut. Ne donne *IAM Approver* qu'à des comptes distincts des demandeurs. Le workflow de `iam-automation` l'interdit explicitement.
- **Contournement** : la SoD midPoint ne voit que les attributions faites dans midPoint. Un ajout direct dans LDAP ou Keycloak n'est repéré que par `iam-automation` (`SOD_VIOLATION`).
- **Deux sources de vérité** : toute nouvelle paire SoD doit être ajoutée dans `020-roles.xml` **et** dans `policy.yaml`.