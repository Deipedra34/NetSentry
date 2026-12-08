# Development shortcuts. Each target runs exactly what CI runs (see
# .github/workflows/ci.yml and README.md "Development and CI"), so a green
# `make check` locally means the same checks pass in CI. Without make, copy
# the command after the target name.

PYTHON ?= python

.PHONY: help install test coverage lint typecheck security audit check

help:
	@echo "make install    install the development requirements"
	@echo "make test       run the test suite"
	@echo "make coverage   run the tests with coverage and the threshold check"
	@echo "make lint       ruff"
	@echo "make typecheck  mypy"
	@echo "make security   bandit"
	@echo "make audit      pip-audit (needs network access)"
	@echo "make check      lint, typecheck, security and test"

install:
	$(PYTHON) -m pip install -r requirements-dev.txt

test:
	$(PYTHON) -m pytest -q

coverage:
	$(PYTHON) -m pytest -q --cov --cov-report=term --cov-report=xml

lint:
	$(PYTHON) -m ruff check .

typecheck:
	$(PYTHON) -m mypy

security:
	$(PYTHON) -m bandit -q -c pyproject.toml -r src main.py scripts docker

audit:
	$(PYTHON) -m pip_audit -r requirements.txt

check: lint typecheck security test
