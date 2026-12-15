.PHONY: help install test tornado rescuechain verify lint clean run run-all config bench bench-quick

help:
	@echo "White Swan A.R.T. — Autonomous Rescue Taskforce Governance"
	@echo ""
	@echo "Available tasks:"
	@echo "  make install          Install dependencies"
	@echo "  make config           Display unified configuration"
	@echo "  make run              Run all operations (unified orchestrator) ⭐"
	@echo "  make test             Run the A.R.T. and kernel test suites (as CI does)"
	@echo "  make tornado          Run Tornado scenario with 6 decisions"
	@echo "  make rescuechain      Run RescueChain scenario with 7 decisions"
	@echo "  make verify           Verify both mission ledgers (fails if one is invalid)"
	@echo "  make lint             Run code style checks (flake8, black, isort)"
	@echo "  make bench            Benchmark the kernel and Decision Ledger (see docs/BENCHMARKS.md)"
	@echo "  make bench-quick      Fast benchmark smoke run"
	@echo "  make clean            Remove artifacts (*.pyc, __pycache__, ledgers)"
	@echo "  make run-all          Run all scenarios and verify (legacy)"
	@echo ""

install:
	@echo "Installing dependencies..."
	pip install -r requirements.txt
	@echo "✓ Dependencies installed"

config:
	@echo "White Swan A.R.T. — Configuration Summary"
	@echo ""
	python config.py
	@echo ""

run: clean install
	@echo ""
	@echo "╔════════════════════════════════════════════════════════╗"
	@echo "║  White Swan A.R.T. — Unified Operations Orchestrator    ║"
	@echo "╚════════════════════════════════════════════════════════╝"
	@echo ""
	python main.py all -v
	@echo ""
	@echo "✓ Operations complete — see OPERATIONS_REPORT.json"
	@echo ""

test:
	@echo "Running White Swan A.R.T. and kernel test suites..."
	pytest test_white_swan_art.py tests -v --tb=short
	@echo "✓ Test suites complete"

tornado:
	@echo "Running Tornado Scenario..."
	python white_swan_art.py
	@echo "✓ Tornado scenario complete"

rescuechain:
	@echo "Running RescueChain Scenario..."
	python -c "from white_swan_art import run_rescuechain; run_rescuechain()"
	@echo "✓ RescueChain scenario complete"

verify:
	@echo "Verifying mission ledger integrity..."
	python main.py verify --no-report
	@echo "✓ Verification complete"

bench:
	@echo "Benchmarking the WhiteSwan kernel and Decision Ledger..."
	python -m benchmarks --compare benchmarks/results/baseline.json

bench-quick:
	python -m benchmarks --profile quick --out benchmarks/results/quick.json

lint:
	@echo "Running code style checks..."
	@echo "  Checking with flake8..."
	flake8 white_swan_art.py governance_ledger.py test_white_swan_art.py main.py config.py --max-line-length=120 --ignore=E203,W503 || true
	@echo "  Checking formatting with black..."
	black --check white_swan_art.py governance_ledger.py test_white_swan_art.py main.py config.py --line-length=120 || true
	@echo "✓ Lint checks complete"

clean:
	@echo "Cleaning artifacts..."
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete
	find . -type f -name "*.pyo" -delete
	find . -type d -name ".pytest_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".egg-info" -exec rm -rf {} + 2>/dev/null || true
	rm -f art_tornado_ledger.json rescuechain_ledger.json demo_ledger.json OPERATIONS_REPORT.json
	rm -f .coverage .dmypy.json dmypy.json
	@echo "✓ Clean complete"

run-all: clean install test tornado rescuechain verify
	@echo ""
	@echo "╔════════════════════════════════════════════════════════╗"
	@echo "║  White Swan A.R.T. — Full Test & Scenario Run Complete  ║"
	@echo "║  ✓ Dependencies installed                              ║"
	@echo "║  ✓ Test suites passed                                  ║"
	@echo "║  ✓ Tornado scenario executed (6 decisions)             ║"
	@echo "║  ✓ RescueChain scenario executed (7 decisions)         ║"
	@echo "║  ✓ All ledgers verified (cryptographic integrity)      ║"
	@echo "╚════════════════════════════════════════════════════════╝"
	@echo ""
