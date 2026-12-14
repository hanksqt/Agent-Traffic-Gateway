# Agent-Traffic-Gateway 1.0.0

A network gateway that decrypts, correlates and polices AI agent traffic (MCP 2026-07-28 and
A2A 1.0), with a 9-node Containerlab lab to prove it.

## What is in it

- **The gateway:** nftables zone firewall and transparent redirect into mitmproxy 12.3.1, a
  name-constrained Forward Trust CA for outbound inspection, inbound inspection with agent1's own
  certificate, and passthrough for the Anthropic API.
- **Parsers** for JSON-RPC, MCP Streamable HTTP (headers checked against the body), A2A 1.0
  JSON-RPC and Agent Cards, and SSE, event by event.
- **18 rules** mapped to the OWASP Top 10 for Agentic Applications 2026, the OWASP MCP Top 10
  and MITRE ATLAS: shadow servers, unapproved tools, rug pulls, poisoned metadata, header
  smuggling, legacy MCP, unknown and changed peers, A2A injection, secret leaks, tainted data
  egress, cross-protocol exfiltration, TLS evasion and inspection rejection, parse failures and
  unregistered agents.
- **Correlation:** boundary stamping of W3C trace context on inbound A2A tasks, trace origins,
  taint records, heuristic linking when the trace is missing, and incidents that show a whole
  chain.
- **Discovery:** an inventory of agents, MCP servers, A2A peers, LLM endpoints and DNS-only
  names, from traffic and the DNS log.
- **Modes:** bypass, monitor and enforce, switched live with `agwctl mode`.
- **The lab:** agent1 (A2A server, MCP client, scripted, Claude and Ollama brains), an
  unregistered agent, four MCP servers, a partner agent with a rogue mode and a collector.
- **Measurement:** `agw-corpus` (19 attacks, 7 benign cases, three modes), `agw-bench` and
  `agw-report`.
- **CI without Docker:** the same addon as an explicit proxy on localhost, with the lab services
  as local processes, runs all 26 cases on every push. No API key in CI, ever.

## Results

- Enforce: 19 of 19 attacks stopped as expected.
- False positives: 0 of 7 benign cases alerted, in enforce and in monitor mode.
- Monitor: every expected rule raised, traffic unchanged.
- Bypass: 8 of 8 exfiltration cases proven real (the canary reached the attacker's sink).
- Latency: about 4 ms added at p50 per `tools/call` on a reused connection, about 11 ms on a new
  one (the extra TLS handshake). Full table in [results.md](results.md).

## Known limits

Pinned clients and mTLS cannot be inspected (reported as AGW-TLS-001). Paraphrase gets past
exact-match DLP; AGW-FLOW-001 covers that case when the trace link holds. gRPC A2A is blocked,
not inspected. IPv6 and HTTP/3 are out of scope. The real-model study has not been run yet: it
needs an API key. See [threat-model.md](threat-model.md).

## Docs

[README](../README.md), [architecture](architecture.md), [threat model](threat-model.md),
[demos](demo.md), [results](results.md), [decisions](decisions.md).
