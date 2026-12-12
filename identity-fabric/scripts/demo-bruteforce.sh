#!/usr/bin/env bash
# Génère 12 échecs d'authentification (client de démo "demo-cli" avec direct grant) sur frank.zahra.
# NB : la protection brute-force de Keycloak verrouille temporairement le compte (comportement attendu).
set -euo pipefail
KC=${KC:-http://localhost:8080}
echo ">> 12 échecs de login sur le realm workforce (frank.zahra)"
for i in $(seq 1 12); do
  curl -s -o /dev/null -w "%{http_code} " -X POST "$KC/realms/workforce/protocol/openid-connect/token" \
    -d grant_type=password -d client_id=demo-cli -d username=frank.zahra -d "password=wrong-$i"
done
echo
echo "Lancer ensuite:  make scan   puis consulter le dashboard et http://localhost:8025 (e-mail SOC)."
