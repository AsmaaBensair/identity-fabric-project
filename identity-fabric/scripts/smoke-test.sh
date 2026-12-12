#!/usr/bin/env bash
# Vérifie que les services répondent et que la fédération/realms sont importés.
KC=${KC:-http://localhost:8080}
ok=0; ko=0
check() { if curl -fsS -m 8 -o /dev/null "$2"; then echo "OK   $1"; ok=$((ok+1)); else echo "FAIL $1 ($2)"; ko=$((ko+1)); fi; }
for r in workforce customers tenant-acme tenant-globex; do
  check "realm $r (OIDC discovery)" "$KC/realms/$r/.well-known/openid-configuration"
done
check "SAML descriptor tenant-globex" "$KC/realms/tenant-globex/protocol/saml/descriptor"
check "Dashboard IAM"                  "http://localhost:8000/healthz"
check "portal-api (healthz)"           "http://localhost:8100/healthz"
check "portal-web (healthz)"           "http://localhost:3000/healthz"
check "Elasticsearch"                  "http://localhost:9200"
check "Kibana"                         "http://localhost:5601/api/status"
check "midPoint"                       "http://localhost:8180/midpoint/"
check "MailHog"                        "http://localhost:8025"
echo "--- $ok OK / $ko FAIL"
[ "$ko" -eq 0 ]
