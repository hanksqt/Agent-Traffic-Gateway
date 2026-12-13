# Targets from PROJECT_SPEC.md Section 4.5. Later phases add their own targets.
SHELL := /bin/bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

.PHONY: help preflight sync lint test ci check-p0 check-p1

help:
	@grep -E '^[a-z0-9-]+:' Makefile | cut -d: -f1 | sort | tr '\n' ' '; echo

preflight:
	bash scripts/preflight.sh

sync:
	uv sync --locked --all-extras

lint:
	uv run ruff check .
	uv run ruff format --check .

test:
	uv run pytest -m "not lab"

# The corpus step joins in Phase 8, when agw-corpus exists.
ci: lint
	uv run pytest -m "unit or addon or e2e_local"

check-p0: preflight

check-p1:
	uv lock --check
	$(MAKE) --no-print-directory lint
	uv run pytest -m unit
	git check-ignore -q CLAUDE.md
	@echo "check-p1: PASS (also confirm the latest CI run on main is green: gh run list --limit 1)"
