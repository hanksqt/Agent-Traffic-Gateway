# Agent-Traffic-Gateway

A network gateway that decrypts, inspects, correlates and polices AI agent traffic (MCP 2026-07-28 and A2A 1.0) inside a Containerlab lab on WSL2. It sits between agents, MCP servers and A2A partners, sees every JSON-RPC message, and blocks shadow servers, poisoned tool definitions, data exfiltration and cross-protocol attack chains.

**Status: work in progress.** The build follows the phases in [PROJECT_SPEC.md](PROJECT_SPEC.md).

## Results

Detection, false positives, latency and versions: [docs/results.md](docs/results.md), built by
`agw-report build`.

## Known limit: paraphrase beats exact-match DLP

AGW-DLP-002 (tainted data egress) matches what a confidential tool result gave an agent: its
canaries and secrets, and 32-character windows of its normalized text, raw or decoded. A model
that retells a confidential document in its own words beats that check. AGW-FLOW-001 is the
control that does not depend on wording: when the trace ties a tool call to a task that started
outside (in the internet zone), the confidential result is withheld before the agent ever sees
it.
