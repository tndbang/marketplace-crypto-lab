.PHONY: up down init-vault seed test-baseline test-mitigated bench export-audit clean

PYTHON ?= .venv/bin/python
COMPOSE := docker compose --profile full

up:
	$(COMPOSE) up -d --build
	$(MAKE) init-vault

down:
	$(COMPOSE) down

init-vault:
	docker compose restart vault
	sleep 3
	docker compose exec -T vault sh /vault/init-vault.sh

seed:
	$(PYTHON) -m tests.seed --reset-audit

test-baseline:
	$(MAKE) init-vault
	SECURITY_MODE=baseline $(COMPOSE) up -d --no-deps --force-recreate order-service payment-adapter
	SECURITY_MODE=baseline $(PYTHON) -m tests.seed --reset-audit
	SECURITY_MODE=baseline $(PYTHON) -m pytest tests/security_tests -v -s --color=no | tee evidence/baseline/pytest_report.txt

test-mitigated:
	$(MAKE) init-vault
	SECURITY_MODE=mitigated $(COMPOSE) up -d --no-deps --force-recreate order-service payment-adapter
	SECURITY_MODE=mitigated $(PYTHON) -m tests.seed --reset-audit
	SECURITY_MODE=mitigated $(PYTHON) -m pytest tests/security_tests -v -s --color=no | tee evidence/mitigated/pytest_report.txt

bench:
	$(PYTHON) -m tests.benchmarks.bench_runner --requests 100 --warmup 5 --repeats 3 --concurrencies 20,50

export-audit:
	$(PYTHON) -m tests.export_audit

clean:
	$(COMPOSE) down -v

