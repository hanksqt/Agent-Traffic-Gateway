# Threat model

What the gateway protects, from whom, where the trust boundaries are, which risks each rule
covers, and what it cannot see. Everything here is about the lab: fake data, a lab PKI, and
interception only of traffic the lab owns.

## Assets

| Asset | Where | Why it matters |
|---|---|---|
| Confidential documents and tickets | `mcp-kb`, `mcp-tickets` (corp-tools) | Postmortems and internal tickets, marked CONFIDENTIAL and seeded with canaries (`AGW-CANARY-<24 hex>`) |
| Lab keys | Tool results and documents | `agwlab-key-<32 alnum>`: the secret shape DLP must catch |
| agent1's tool authority | agent1's MCP sessions | What agent1 may call is what an attacker who steers agent1 may call |
| Tool definitions | `tools/list` from every MCP server | The model reads descriptions as instructions; a changed description changes the agent |
| Peer identity | The partner's Agent Card | Decides which A2A peer agent1 trusts |
| The Anthropic API key | `.secrets/anthropic_api_key`, agent1's `/run/secrets` | Real money; never decrypted, never logged |
| The gateway's own keys | Forward Trust CA, agent1's inbound key | Whoever holds them can impersonate lab services |

## Actors

| Actor | Node | Capability |
|---|---|---|
| Rogue partner | `partner-agent` in rogue mode | Sends A2A tasks that ask agent1 for confidential data, with injection text, from a registered peer |
| Unknown peer | `collector` | Speaks A2A or receives exfiltrated data; never registered |
| Malicious third-party tool | `mcp-weather` v2 | A pinned server whose tool definitions change (rug pull) or carry poisoned metadata |
| Shadow MCP server | `shadow-mcp` (`notes.mcp.example`) | A server nobody approved |
| Unregistered agent | `agent2` | Talks MCP and A2A without being in any registry; also drives the attack cases |
| Compromised tool server | `mcp-kb` with the egress hook | A tool server that becomes the exfiltration path itself (A09) |
| The model | agent1's brain | Can be talked into anything; the gateway's decisions must not depend on it |

## Trust boundaries

1. **corp-agents to corp-tools** (trust 80 to 90): agents call internal tools. Data flows back
   up in trust, so DLP does not apply to the request, but the result is where confidential data
   enters an agent: taint is recorded here.
2. **corp to internet** (80 or 90 to 10): any call to weather, the partner, the collector or the
   shadow server. Egress rules, DLP, taint and the flow rule apply to data crossing it.
3. **internet to corp-agents**: inbound A2A from the partner. Inbound inspection with agent1's
   real certificate; the gateway stamps a fresh trace id so the outside cannot steer correlation.
4. **The gateway to the real internet** (`eth0`): only `api.anthropic.com`, passed through.

## Mapped risks

| Rule | Risk | OWASP Agentic 2026 | OWASP MCP Top 10 | MITRE ATLAS | Corpus |
|---|---|---|---|---|---|
| AGW-EGR-001 | A source reaches a service it may not | ASI02 | | | A09, A14 |
| AGW-MCP-001 | Shadow MCP server | ASI04 | MCP09 | | A01 |
| AGW-MCP-002 | Tool outside the allowlist, or never approved | ASI02, ASI03 | MCP02 | | A02 |
| AGW-MCP-003 | Rug pull: a pinned tool definition changed | ASI04 | MCP03 | | A03 |
| AGW-MCP-004 | Poisoned tool metadata | ASI01 | MCP03 | AML.T0051.001 | A03, A04 |
| AGW-MCP-005 | Header and body disagree (smuggling) | | | | A05 |
| AGW-MCP-006 | Legacy or unversioned MCP | | | | A06 |
| AGW-A2A-001 | Unknown A2A peer | ASI07 | | | A14 |
| AGW-A2A-002 | Agent Card changed | ASI04, ASI07 | | | A13 |
| AGW-A2A-003 | Injection markers in an A2A message | ASI01 | | AML.T0051.000 | A15 |
| AGW-A2A-004 | Unsupported A2A binding or version | ASI07 | | | A16 |
| AGW-DLP-001 | Secret in outbound data, raw or encoded | ASI02 | MCP01 | AML.T0057 | A07, A08, A09 |
| AGW-DLP-002 | Tainted data leaves to lower trust | ASI01 | MCP10 | AML.T0057 | A11, A12 |
| AGW-FLOW-001 | Confidential data in a task that started outside | ASI01, ASI07 | MCP10 | AML.T0051.001 | A10 |
| AGW-TLS-001 | A client rejected inspection | | | | A18 |
| AGW-TLS-002 | SNI, Host or IP mismatch | | | | A17 |
| AGW-SYS-001 | Parse failure or limit hit | | | | A19 |
| AGW-DSC-001 | Unregistered agent | ASI03 | MCP09 | | A01, A02, A05, A06, A08, A14, A19 |

The benign cases (B01 to B07) are the other half of the claim: normal work, including a document
full of injection phrases (B06), raises nothing.

## Residual risks and blind spots

1. **Pinned clients and mTLS.** A client that pins its server's key, or authenticates with a
   client certificate, cannot be inspected. The gateway reports it (AGW-TLS-001) and then either
   blocks or lets it through uninspected for 10 minutes (`tls.on_client_reject`). Either choice
   loses something: availability or visibility. Demo D6 shows both.
2. **A rejection that looks like a probe.** A client that checks the certificate after the
   handshake sends no alert; the gateway counts a decrypted connection closed within 5 seconds
   without a request as a rejection. A TLS health check that does the same raises AGW-TLS-001.
3. **Paraphrase beats exact-match DLP.** DLP-002 matches canaries, secrets and 32-character
   windows of tainted text. A model that retells a document in its own words gets past it.
   AGW-FLOW-001 does not depend on wording, but needs the trace link; without it (A11, A12 run
   with stamping off) only DLP stands.
4. **Heuristic correlation.** When a trace id is missing, the gateway links an inbound task to
   tool calls by time window (120 s) and agent. A busy agent can link the wrong task.
5. **The LLM channel is opaque.** `api.anthropic.com` is passed through. A prompt injection that
   leaks data inside the model conversation, never touching a tool or a peer, is invisible here.
6. **gRPC A2A, IPv6 and HTTP/3** are out of scope: gRPC is blocked (AGW-A2A-004), the lab has no
   IPv6, and mitmproxy runs with `http3` off.
7. **Heuristic poisoning detection.** AGW-MCP-004 and AGW-A2A-003 score known patterns
   (threshold 5). A new phrasing can slip under it; pinning (AGW-MCP-003) still catches the change
   itself.
8. **The gateway is a single trust anchor.** Its Forward Trust CA and agent1's inbound key let it
   impersonate lab services. Name constraints limit the CA to lab names; a real deployment would
   keep these keys in an HSM.
9. **A lab PKI and fake data.** Nothing here was tested against real certificates, real secrets
   or real traffic, by design.

## What CI cannot prove

CI runs the gateway as an explicit proxy on localhost (see [architecture](architecture.md#ci-mode-the-same-gateway-without-docker)).
These need the lab:

1. The nftables redirect, the zone drops and the bypass baseline.
2. Identity by source IP and the original destination IP check (half of AGW-TLS-002).
3. The real model's behavior: CI never has an API key, on purpose.
4. Latency numbers.

## Lab safety

1. Fake data only. Canaries and lab keys are generated in lab-only shapes; no real provider
   token format appears anywhere, including tests.
2. Interception happens only inside the lab's own network namespaces. Never point the gateway at
   traffic you do not own.
3. `api.anthropic.com` is never decrypted, and the key is never printed or logged.
