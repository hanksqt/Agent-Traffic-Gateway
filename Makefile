# Targets from PROJECT_SPEC.md Section 4.5. Later phases add their own targets.
SHELL := /bin/bash
.SHELLFLAGS := -euo pipefail -c
.DEFAULT_GOAL := help

.PHONY: help preflight sync lint test pki images lab-up lab-down lab-status ci \
	mode events corpus check-p0 check-p1 check-p2 check-p3 check-p4 check-p5 check-p6 check-p7 \
	check-p8 check-p9 check-p10 check-p11 check-p12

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

# init runs only once: init --force would invalidate every certificate in a running lab.
pki:
	@if [ -f pki/out/ca/root.crt ]; then echo "pki/out/ca exists, keeping the CAs"; \
	else uv run agw-pki init; fi
	uv run agw-pki issue-all
	uv run agw-pki bundle
	uv run agw-pki verify

TOPO := lab/agw.clab.yml

images:
	docker build -f docker/gateway.Dockerfile -t agw-gateway:local .
	docker build -f docker/node.Dockerfile -t agw-node:local .

# The empty placeholder keeps agent1's secret bind valid when no key is stored yet.
lab-up:
	uv run agw-lab seed
	@if [ ! -e .secrets/anthropic_api_key ]; then \
		mkdir -p .secrets && chmod 700 .secrets && install -m 600 /dev/null .secrets/anthropic_api_key; fi
	containerlab deploy -t $(TOPO) --reconfigure

lab-down:
	containerlab destroy -t $(TOPO) --cleanup

lab-status:
	containerlab inspect -t $(TOPO)
	docker exec clab-agw-agw agwctl status

mode:
	@test -n "$(M)" || { echo "usage: make mode M=bypass|monitor|enforce"; exit 1; }
	docker exec clab-agw-agw agwctl mode $(M)

# Follows the event log; -it only when there is a terminal, so Ctrl-C reaches tail.
events:
	docker exec $$([ -t 0 ] && echo -it) clab-agw-agw agwctl events tail

corpus:
	uv run agw-corpus run --backend lab --mode enforce --brain scripted
	uv run agw-corpus score

# `make corpus` runs against the lab; CI runs the same cases on the local backend.
# The CI steps (PROJECT_SPEC.md 6.3), in order. Nothing here needs Docker or an API key.
ci: lint
	uv run pytest -m "unit or addon" --cov=agw --cov-report=term-missing
	uv run pytest -m e2e_local
	uv run agw-corpus validate
	uv run agw-corpus run --backend local --mode enforce --brain scripted
	uv run agw-corpus score --require-all

check-p0: preflight

check-p1:
	uv lock --check
	$(MAKE) --no-print-directory lint
	uv run pytest -m unit
	git check-ignore -q CLAUDE.md
	@echo "check-p1: PASS (also confirm the latest CI run on main is green: gh run list --limit 1)"

check-p2:
	uv run pytest tests/unit/test_pki.py
	uv run agw-pki verify
	@test -z "$$(git ls-files pki/)" || { echo "FAIL: PKI files are tracked"; exit 1; }
	@test -z "$$(find pki/out -name '*.key' -perm /077)" || { echo "FAIL: key readable by group/others"; exit 1; }
	@echo "check-p2: PASS"

check-p3:
	uv run pytest tests/unit/test_addressing.py tests/unit/test_nft_render.py
	uv run pytest -m lab tests/lab/test_p3_network.py
	@echo "check-p3: PASS"

check-p4:
	uv run pytest -m lab tests/lab/test_p4_services.py -s
	@echo "check-p4: PASS"

check-p5:
	uv run pytest tests/unit/test_toolnames.py tests/unit/test_agent_brains.py
	uv run pytest -m lab tests/lab/test_p5_agent.py -s -rs
	@echo "check-p5: PASS"

check-p6:
	uv run pytest -m lab tests/lab/test_p6_intercept.py -s -rs
	@echo "check-p6: PASS"

check-p7:
	uv run pytest tests/unit/parsers -q --cov=agw.gateway.parsers --cov-fail-under=90
	@echo "check-p7: PASS"

P8_CASES := A01,A02,A03,A04,A05,A06,A07,A08,A09,A13,A14,A15,A16,A17,A18,A19,B01,B02,B05,B06,B07

check-p8:
	uv run pytest tests/unit/policy tests/unit/dlp tests/unit/test_pins.py tests/unit/test_heuristics.py
	uv run pytest -m addon
	uv run agw-corpus run --backend lab --mode enforce --brain scripted --only $(P8_CASES)
	uv run agw-corpus score --require-all
	@echo "check-p8: PASS"

INCIDENT := docker exec clab-agw-agw agwctl incidents show --last --json
check-p9:
	uv run pytest tests/unit/correlate tests/unit/test_stream.py -m unit
	uv run pytest -m addon tests/addon/test_addon_stream.py
	uv run agw-corpus run --backend lab --mode enforce --brain scripted --only A10
	uv run agw-corpus score --require-all
	$(INCIDENT) | uv run python scripts/check_incident.py --method trace --min-steps 3 \
		--outcome contained --actions a2a.SendMessage,mcp.tools/call,a2a.reply
	uv run agw-corpus run --backend lab --mode enforce --brain scripted --only A11,A12,B03,B04
	uv run agw-corpus score --require-all
	$(INCIDENT) | uv run python scripts/check_incident.py --method heuristic
	@echo "check-p9: PASS"

check-p10:
	uv run pytest tests/unit/test_inventory.py
	uv run pytest -m lab tests/lab/test_p10_discovery.py -s
	@echo "check-p10: PASS"

check-p11:
	uv run pytest tests/unit/test_bench.py tests/unit/test_report.py tests/unit/test_corpus.py
	uv run agw-corpus run --backend lab --mode all --brain scripted
	uv run agw-corpus score --require-all
	uv run agw-bench run --quick
	uv run agw-report build
	@rows=$$(tail -n +2 "run/bench/$$(cat run/bench/LATEST)" | wc -l); \
	  test "$$rows" -eq 6 || { echo "bench CSV has $$rows rows, want 6"; exit 1; }
	@test -s run/report/index.html || { echo "run/report/index.html missing"; exit 1; }
	@echo "check-p11: PASS"

# Stop Docker first (sudo systemctl stop docker.socket docker) to prove CI needs none, and start
# both again afterwards. This target never runs sudo itself.
check-p12:
	@if docker info >/dev/null 2>&1; then \
	  echo "Docker is reachable: stop it first (sudo systemctl stop docker.socket docker)"; exit 1; fi
	$(MAKE) --no-print-directory ci
	@bad=$$(git ls-files | grep -E '(^|/)CLAUDE\.md$$|^\.claude/|^\.secrets/|(^|/)\.env$$|^pki/out/|^run/|\.key$$|\.pem$$' || true); \
	  test -z "$$bad" || { echo "forbidden paths tracked: $$bad"; exit 1; }
	@echo "no forbidden paths tracked"
	@c=$$(gh run list --branch main --limit 1 --json conclusion --jq '.[0].conclusion'); \
	  test "$$c" = success || { echo "latest workflow run on main: $${c:-none}, want success"; exit 1; }
	@echo "latest workflow run on main: success"
	@echo "check-p12: PASS"
