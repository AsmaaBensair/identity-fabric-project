.PHONY: up up-wazuh down reset logs ps scan report realms demo-lifecycle demo-escalation demo-workflow demo-bruteforce hr-sync test smoke

AUTO = docker compose exec -T iam-automation python -m app.main

up:
	docker compose up -d --build

up-wazuh:
	docker compose --profile wazuh up -d --build

down:
	docker compose --profile wazuh down

reset:   ## supprime TOUTES les données (volumes) et repart de zéro
	docker compose --profile wazuh down -v

ps:
	docker compose ps

logs:
	docker compose logs -f --tail=100 iam-automation keycloak portal-web portal-api

realms:  ## régénère keycloak/realms/*.json
	python3 keycloak/tools/gen_realms.py

scan:
	$(AUTO) scan

report:
	$(AUTO) report -o /reports/iam-audit-manual.pdf
	@echo "PDF dans ./reports/iam-audit-manual.pdf"

hr-sync:
	$(AUTO) lifecycle hr-sync

demo-lifecycle:
	$(AUTO) lifecycle create zoe.new Zoe New zoe.new@fabric.local Finance
	$(AUTO) lifecycle modify zoe.new --department IT
	$(AUTO) lifecycle suspend zoe.new --reason demo --strip-access
	$(AUTO) lifecycle reactivate zoe.new
	$(AUTO) lifecycle suspend zoe.new --reason demo
	$(AUTO) lifecycle delete zoe.new

demo-escalation:
	./scripts/demo-escalation.sh

demo-workflow:
	./scripts/demo-workflow.sh

demo-bruteforce:
	./scripts/demo-bruteforce.sh

test:   ## moteur + applications
	cd iam-automation && python -m pytest -q
	cd apps/portal-api && python -m pytest -q
	cd apps/portal-web && python -m pytest -q

smoke:
	./scripts/smoke-test.sh
