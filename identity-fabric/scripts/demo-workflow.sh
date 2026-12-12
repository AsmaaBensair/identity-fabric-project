#!/usr/bin/env bash
# Workflow d'accès : rejet SoD, demande privilégiée (pending) puis approbation par un tiers.
set -euo pipefail
cd "$(dirname "$0")/.."
A="docker compose exec -T iam-automation python -m app.main"
echo ">> 1. alice.martin (finance-user) demande it-admin  => rejet SoD attendu"
$A request alice.martin it-admin --requester alice.martin
echo ">> 2. frank.zahra demande it-admin => pending (approbation requise)"
$A request frank.zahra it-admin --requester frank.zahra
echo ">> 3. Approbation par carol.benali (tiers) depuis le dashboard http://localhost:8000"
echo "   ou:  curl -XPOST localhost:8000/api/requests/<id>/decision -d '{\"decision\":\"approve\",\"approver\":\"carol.benali\"}'"
echo "   NB : frank.zahra étant hors baseline it-admin, le prochain scan lèvera une escalade (la baseline doit être mise à jour dans policy.yaml)."
