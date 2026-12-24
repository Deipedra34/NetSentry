# Development shortcuts. Each target runs exactly what CI runs (see
# .github/workflows/ci.yml and README.md "Development and CI"), so a green
# `make check` locally means the same checks pass in CI. Without make, copy
# the command after the target name.

PYTHON ?= python

.PHONY: help install test coverage lint typecheck security audit check version-check \
	bench-quick bench bench-full bench-profile bench-compare

help:
	@echo "make install    install the development requirements"
	@echo "make test       run the test suite"
	@echo "make coverage   run the tests with coverage and the threshold check"
	@echo "make lint       ruff"
	@echo "make typecheck  mypy"
	@echo "make security   bandit"
	@echo "make audit      pip-audit (needs network access)"
	@echo "make version-check  the version in src/__init__.py and CHANGELOG.md agree"
	@echo "make check      lint, typecheck, security and test"
	@echo "make bench-quick    the benchmarks at the quick scale (under a minute)"
	@echo "make bench          the benchmarks at the default scale"
	@echo "make bench-full     the benchmarks at the full scale (1M rows, 3M-packet flood)"
	@echo "make bench-profile  cProfile of the pipeline (TARGET=detectors or sniffer for others)"
	@echo "make bench-compare  compare two results: make bench-compare A=base.json B=head.json"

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
	$(PYTHON) -m bandit -q -c pyproject.toml -r src main.py scripts docker benchmarks

# the ignored ID and why: see the audit job in .github/workflows/ci.yml
audit:
	$(PYTHON) -m pip_audit -r requirements.txt --ignore-vuln CVE-2026-137940

check: lint typecheck security test

version-check:
	$(PYTHON) scripts/check_version.py

# Performance benchmarks (docs/performance.md). They never capture traffic
# or touch the firewall. Results go to BENCH_DIR, which is not tracked.
BENCH_DIR ?= benchmark-results
TARGET ?= pipeline

bench-quick:
	$(PYTHON) -m benchmarks run --quick --output-dir $(BENCH_DIR)

bench:
	$(PYTHON) -m benchmarks run --output-dir $(BENCH_DIR)

bench-full:
	$(PYTHON) -m benchmarks run --full --output-dir $(BENCH_DIR)

bench-profile:
	$(PYTHON) -m benchmarks profile --quick --target $(TARGET) --output-dir $(BENCH_DIR)

bench-compare:
	$(PYTHON) -m benchmarks compare $(A) $(B)
