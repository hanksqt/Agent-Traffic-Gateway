# Changelog

## 1.0.1 (2026-12-14)

- Real model study run with claude-haiku-5-5: 30 tasks, one leak (A12 in monitor mode), about 0.02 USD.
- Fix: `--brain` now reaches agent1's A2A server too (`agw-agent set-brain`), so A2A cases in a model run use the model.
- Model study counts "not reached" when the gateway stopped an attack before agent1's model saw it.
- Fix: each corpus run keeps the canaries it used, so a report built after `make lab-up` still scores older runs correctly.

## 1.0.0 (2026-12-14)

- Phase 0: preflight script, `.gitignore`.
- Phase 1: Python project, tooling, CI skeleton.
- Phase 2: lab PKI (`agw-pki`), `lab/addressing.yaml`.
- Phase 3: images, Containerlab topology, dnsmasq, nftables zone firewall (bypass mode).
- Phase 4: lab services (tickets, kb, weather, shadow, collector, partner), `agw-svc`, `agw-actor`, canaries.
- Phase 5: agent1 (`agw-agent`): A2A server, per-task MCP toolbox, scripted, Claude and Ollama brains, trace context into MCP `_meta`.
- Phase 6: transparent interception in monitor mode (observe only): mitmdump addon, events, `agwctl mode|status|capture|events|fixtures`, lab capture fixtures.
- Phase 7: protocol parsers (JSON-RPC, headers, MCP, A2A, SSE, classify, textwalk), 99% covered.
- Phase 8: policy (schema, loader, overlays, reload), 18 rules, pins and heuristics, DLP detectors, enforcement in the addon (block, tool error, list filtering, quarantine, card and A2A redaction), `agwctl policy|reload|pin|pins|state|overlay`, `agw-corpus` runner and scorer with 16 attacks and 5 benign cases.
- Phase 9: correlation (traceparent, boundary stamping, trace origins, tasks), taint and AGW-DLP-002, AGW-FLOW-001, the SSE inspector, incidents (`incidents.jsonl`, `agwctl incidents list|show`), corpus A10 to A12, B03, B04.
- Phase 10: discovery inventory (agents, MCP servers, A2A peers, LLM endpoints, DNS-only names) saved every 10 s, `agwctl inventory`.
- Phase 11: `agw-corpus run --mode all` and monitor traffic check, model study classifier, `agw-actor bench` and `agw-bench`, `agw-report build` (docs/results.md and run/report/index.html).
- Phase 12: CI without Docker: the `ci` base profile (explicit proxy, proxy-user identity, address map), the local corpus backend and `tests/e2e_local`, all 26 cases in CI; AGW-TLS-001 for clients that reject after the handshake; docs (README, architecture, threat model, demos, release notes); `make check-p12`.
