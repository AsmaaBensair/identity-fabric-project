#!/usr/bin/env bash
# Simule une escalade de privilèges : eve.rossi est ajoutée au groupe LDAP "it-admin" (hors baseline).
set -euo pipefail
cd "$(dirname "$0")/.."
source .env
echo ">> Ajout de eve.rossi au groupe privilégié it-admin (LDAP)"
docker compose exec -T openldap ldapmodify -x -H ldap://localhost -D "cn=admin,dc=fabric,dc=local" -w "$LDAP_ADMIN_PASSWORD" <<EOF
dn: cn=it-admin,ou=groups,dc=fabric,dc=local
changetype: modify
add: member
member: uid=eve.rossi,ou=people,dc=fabric,dc=local
EOF
echo ">> Scan immédiat"
docker compose exec -T iam-automation python -m app.main scan | grep -E '"(new_findings|remediations|errors)"' || true
echo ">> Groupe it-admin après remédiation :"
docker compose exec -T openldap ldapsearch -x -H ldap://localhost -D "cn=admin,dc=fabric,dc=local" -w "$LDAP_ADMIN_PASSWORD" -b "cn=it-admin,ou=groups,dc=fabric,dc=local" member | grep '^member'
echo "Voir http://localhost:8000"
