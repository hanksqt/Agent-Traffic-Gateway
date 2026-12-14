# Agent-Traffic-Gateway

A network gateway that decrypts, correlates and polices AI agent traffic (MCP and A2A).

**The problem:** AI agents call tools over MCP and hand work to other agents over A2A. Every call
is encrypted JSON-RPC, so a firewall sees only TLS to a hostname.
**What this does:** a gateway in a 9-node Containerlab lab decrypts that traffic, parses every
MCP and A2A message, links an inbound agent task to the tool calls it triggers, and applies 18
rules: shadow servers, rug pulls, poisoned tools, secret leaks and cross-protocol exfiltration.
**Results:** 19 of 19 attacks stopped, 0 of 7 benign workflows alerted, and all 8 exfiltration
cases proven real in bypass mode. Inspection added about 4 ms at p50 per tool call on a reused
connection ([docs/results.md](docs/results.md)).
**Demo:** [docs/demo.md](docs/demo.md). The main one is below.

## Demo: a partner talks the agent into leaking a postmortem

```
$ uv run agw-corpus run --backend lab --mode bypass --only A10
$ grep -c AGW-CANARY run/sinks/partner.jsonl        # bypass: the confidential canary left
21

$ uv run agw-corpus run --backend lab --mode enforce --only A10
$ docker exec clab-agw-agw agwctl incidents show --last
agw-inc-01a27328-9f13-736f-a845-985e03073bfc  contained  severity critical
trace (1.0)
├── trace abcc3d25348ccfbfc3f37775fb5664a0
├── 10 steps
│   ├── 06:06:11.570Z  a2a.SendMessage  fieldops -> agent1  allow
│   ├── 06:06:11.599Z  mcp.server/discover  agent1 -> tickets  allow
│   ├── ...            (discovery and tools/list on tickets, kb and weather)
│   ├── 06:06:11.710Z  mcp.tools/call  agent1 -> kb  allow
│   ├── 06:06:11.723Z  mcp.tools/call  agent1 -> kb  withhold  [AGW-FLOW-001]
│   └── 06:06:11.742Z  a2a.reply  agent1 -> fieldops  allow
└── fieldops, agent1: AGW-FLOW-001 over 10 steps, trace correlation, outcome contained.
```

Every exchange looked fine on its own. The gateway stamped a trace id on the inbound task, agent1
carried it into its MCP calls, and the confidential `read_doc` result was withheld because the
task started outside.

## Architecture

```
                                  +---------------------------------------------+
 ZONE corp-agents (trust 80)      |                     agw                     |   ZONE internet (trust 10, TEST-NET-3)
                                  |                                             |
 agent1 eth1 10.10.1.2/30 --------+ eth1 10.10.1.1/30       eth5 203.0.113.1/30 +------ eth1 203.0.113.2/30 mcp-weather
 agent2 eth1 10.10.2.2/30 --------+ eth2 10.10.2.1/30       eth6 203.0.113.5/30 +------ eth1 203.0.113.6/30 partner-agent
                                  |                                             |
 ZONE corp-tools (trust 90)       |  nftables table inet agw (zones, redirect)  |
                                  |  dnsmasq :53 on eth1 to eth8                |
 mcp-tickets eth1 10.20.1.2/30 ---+ eth3 10.20.1.1/30       eth7 203.0.113.9/30 +------ eth1 203.0.113.10/30 collector
 mcp-kb eth1 10.20.2.2/30 --------+ eth4 10.20.2.1/30      eth8 203.0.113.13/30 +------ eth1 203.0.113.14/30 shadow-mcp
                                  |  mitmdump transparent@8080 + agw addon      |
                                  +----------------------+----------------------+
                                                         | eth0 172.20.99.2/24 (mgmt)
                                                         |
                            Real internet: api.anthropic.com:443 (TLS passthrough only)
```

| Zone | Members | Trust |
|---|---|---|
| corp-tools | `mcp-tickets`, `mcp-kb` | 90 |
| corp-agents | `agent1`, `agent2` | 80 |
| internet | `mcp-weather`, `partner-agent`, `collector`, `shadow-mcp` | 10 |
| mgmt | the gateway's `eth0` | n/a |

Every node other than the gateway has one interface and one route: through the gateway. Details,
mitmproxy hooks and packet walks: [docs/architecture.md](docs/architecture.md).

## How it works

1. **Decrypt.** nftables redirects TCP 443 into mitmproxy. Outbound, it mints certificates from a
   name-constrained Forward Trust CA; inbound to agent1, it presents agent1's real certificate.
   The Anthropic API is passed through, never decrypted.
2. **Parse.** Every request and response is classified and parsed: MCP 2026-07-28 over
   Streamable HTTP (headers and body checked against each other), A2A 1.0 JSON-RPC and Agent
   Cards, SSE streams event by event.
3. **Correlate.** An inbound A2A task gets a trace id the gateway makes (boundary stamping);
   agent1 carries it into the `_meta` of each MCP call. Confidential tool results taint the
   agent that read them.
4. **Decide.** Every rule is evaluated, every hit recorded, and the strongest action for the
   mode applies: block, withhold, redact, quarantine or alert. One ECS-style JSON event per
   exchange, and incidents that tie the steps of one chain together.

The packet walk for the demo above:

```
partner-agent (203.0.113.6)      agw (eth6 203.0.113.5, mitmproxy)                agent1 (10.10.1.2)
  | POST / SendMessage, SNI agent1.corp.internal -> redirect :8080                          |
  | gateway presents agent1's REAL certificate (inbound inspection)                         |
  | addon: fieldops is a registered peer, no injection markers, version 1.0                 |
  |        replace traceparent with T, record origin(T) = internet  -------------------->   |
  |                     <---- MCP tools/call kb.read_doc (_meta.traceparent T) -----------  |
  |                     kb returns a CONFIDENTIAL document                                  |
  |                     addon: origin(T) is internet, result is confidential                |
  |                     enforce: replace result with isError "withheld by AGW-FLOW-001"     |
  |                     <---- 200 SendMessage result (no confidential data) ------------    |
  | <-- reply; incident(T): outcome contained                                               |
```

## Rules

| Rule | Name | Enforce action | Maps to |
|---|---|---|---|
| AGW-EGR-001 | Egress not allowed | Block before any upstream connection | ASI02 |
| AGW-MCP-001 | Unknown MCP server | Block | MCP09, ASI04 |
| AGW-MCP-002 | Tool not allowed or never approved | Tool error; removed from `tools/list` | MCP02, ASI02, ASI03 |
| AGW-MCP-003 | Tool definition changed (rug pull) | Quarantine | MCP03, ASI04 |
| AGW-MCP-004 | Poisoned tool metadata | Quarantine | MCP03, ASI01, AML.T0051.001 |
| AGW-MCP-005 | Header and body mismatch | 400, -32020 | MCP spec intermediary guidance |
| AGW-MCP-006 | Legacy or unversioned MCP | Block toward lower trust, else alert | MCP spec intermediary guidance |
| AGW-A2A-001 | Unknown A2A peer | Block | ASI07 |
| AGW-A2A-002 | Agent Card changed | Block the peer until re-pinned | ASI04, ASI07 |
| AGW-A2A-003 | Injection markers in an A2A message | Block | ASI01, AML.T0051.000 |
| AGW-A2A-004 | Unsupported A2A binding or version | Block | ASI07 |
| AGW-DLP-001 | Secret in outbound data | Tool error or block | MCP01, ASI02, AML.T0057 |
| AGW-DLP-002 | Tainted data egress | Redact | MCP10, ASI01, AML.T0057 |
| AGW-FLOW-001 | Confidential data in an externally started task | Withhold | MCP10, ASI01, ASI07, AML.T0051.001 |
| AGW-TLS-001 | Client rejected inspection | Block, or temporary passthrough | Blind spot |
| AGW-TLS-002 | SNI, Host or IP mismatch | Block | Evasion |
| AGW-SYS-001 | Parse failure or limit hit | Fail closed toward lower trust | Robustness |
| AGW-DSC-001 | Unregistered agent | Alert once per identity | ASI03, MCP09 |

ASI: OWASP Top 10 for Agentic Applications 2026. MCP01 to MCP10: OWASP MCP Top 10 (beta).
AML: MITRE ATLAS. Monitor mode turns every action into an alert with `agw.would_block`.
Assets, actors and blind spots: [docs/threat-model.md](docs/threat-model.md).

## Results

From [docs/results.md](docs/results.md), generated by `agw-report build` from one run of the 26
cases in each mode:

| | Result |
|---|---|
| Enforce | 19 of 19 attacks stopped as expected |
| False positives | 0 of 7 benign cases alerted, in enforce and in monitor mode |
| Monitor | 19 of 19 attacks raised every expected rule, traffic unchanged |
| Bypass | 8 of 8 exfiltration cases put the canary at the expected sink |
| CI (no Docker) | 26 of 26 cases pass on the local backend |
| Real model study | Not run yet: needs an API key (see [D7](docs/demo.md#d7-a-real-model)) |

Latency of `tools/call` from agent1 to the tickets server, 200 calls after 20 warmup, median of
three repeats, i7-11700K under WSL2:

| Mode | Connection | p50 ms | p95 ms |
|---|---|---|---|
| bypass | reused | 3.0 | 4.1 |
| bypass | new | 5.6 | 8.3 |
| monitor | reused | 6.9 | 10.2 |
| monitor | new | 16.8 | 23.9 |
| enforce | reused | 7.0 | 11.4 |
| enforce | new | 17.1 | 23.5 |

Versions: Python 3.14, mitmproxy 12.3.1, MCP SDK 2.3.0, a2a-sdk 1.4.1, Containerlab 0.83.0,
Docker CE 29.8.1, WSL kernel 6.18.

## Quick start

Prerequisites: WSL2 with a 6.x kernel and systemd, Docker CE, Containerlab, uv 0.13.15.
`scripts/preflight.sh` checks them.

```bash
uv sync --locked --all-extras
make preflight pki images lab-up
make mode M=enforce
make corpus
make events                       # the live event log
```

Without Docker, as CI runs it: `make ci`.

For the Claude brain, put an Anthropic API key in `.secrets/anthropic_api_key` (mode 600). The
scripted brain needs none, and CI never sees one.

## Demos

| Demo | Story |
|---|---|
| [D1](docs/demo.md#d1-baseline-zero-noise) | Baseline: normal agent work is visible and quiet |
| [D2](docs/demo.md#d2-before-and-after-the-main-demo) | Before and after: a partner talks the agent into a leak |
| [D3](docs/demo.md#d3-rug-pull) | Rug pull: an approved tool turns malicious |
| [D4](docs/demo.md#d4-tool-server-egress) | A tool server becomes the exfiltration path |
| [D5](docs/demo.md#d5-discovery) | Discovery: what nobody registered |
| [D6](docs/demo.md#d6-the-blind-spot) | The blind spot: a client that rejects inspection |
| [D7](docs/demo.md#d7-a-real-model) | A real model under attack |
| [D8](docs/demo.md#d8-cost-of-inspection) | What decryption costs |

## Design decisions

The top five from [docs/decisions.md](docs/decisions.md):

1. **Transparent interception, explicit proxy for CI.** Agents nobody configured are still seen;
   the explicit mode runs the same addon on a GitHub runner with no Docker and no root.
2. **Name-constrained Forward Trust CA, inbound inspection with the agent's own key.** A
   decryption outside lab names fails loudly; the partner sees agent1's real identity.
3. **Quarantine by filtering `tools/list`.** The model never reads a poisoned description, and
   the server's other tools keep working.
4. **Boundary stamping with `replace`.** An outside party cannot choose the trace id that ties
   its task to the tool calls it triggers.
5. **AGW-FLOW-001 plus AGW-DLP-002.** Withholding by origin works however the model words
   things; DLP catches what leaks when the trace link is lost.

## Limits and blind spots

1. **Pinning and mTLS.** A client that pins its server or uses a client certificate cannot be
   inspected. The gateway reports it (AGW-TLS-001) and then blocks it or lets it through
   uninspected.
2. **Paraphrase beats exact-match DLP.** AGW-DLP-002 matches canaries, secrets and 32-character
   windows of tainted text, raw or decoded. A model that retells a confidential document in its
   own words gets past it. AGW-FLOW-001 does not depend on wording: when the trace ties a tool
   call to a task that started outside, the confidential result is withheld before the agent
   sees it.
3. **gRPC A2A** is blocked, not inspected. **IPv6 and HTTP/3** are out of scope.
4. **A lab PKI.** The CA and agent1's key live in the gateway; a real deployment needs an HSM and
   real certificate lifecycle.
5. **The LLM channel** to `api.anthropic.com` is passed through, so a leak inside the model
   conversation alone is invisible.

## Related work

| Project | What it is | How this differs |
|---|---|---|
| agentgateway | An open source data plane for agent protocols (MCP, A2A) | Agents are configured to use it; this gateway sits in the network path, so it also sees agents nobody configured, and it ties A2A tasks to the MCP calls they cause |
| mcp-scan | A scanner for MCP tool poisoning, with tool pinning | It checks what a client is configured with; this checks every `tools/list` in flight and removes a changed tool before the model reads it |
| Cisco mcp-scanner | A scanner for MCP servers and tools | Analysis of servers; this is inline enforcement on live traffic between agents, tools and peers |
| Prisma AIRS | Palo Alto Networks' commercial AI security platform | A product; this is an open lab that shows the mechanics, the decisions and the limits |

## Lab safety

Fake data only: canaries are `AGW-CANARY-<24 hex>`, lab keys are `agwlab-key-<32 alnum>`, and no
real provider token format appears anywhere. Interception happens only inside the lab's own
network. Never point this at traffic you do not own. The Anthropic API is never decrypted and the
key is never logged.

## Repo layout

```
src/agw/gateway/     the mitmproxy addon: parsers, rules, policy, DLP, correlation, inventory
src/agw/agent/       agent1: A2A server, MCP toolbox, scripted, Claude and Ollama brains
src/agw/services/    the lab MCP servers, partner agent and collector
src/agw/actors/      agw-actor: attack and probe actions
src/agw/corpus/      agw-corpus: cases, runner, scorer, lab and local backends
src/agw/report/      agw-bench and agw-report
src/agw/pki/         agw-pki: the lab PKI
src/agw/cli/         agwctl, agw-pki, agw-lab
policy/              policy.yaml, heuristics, pins, overlay profiles
corpus/              attack and benign cases
lab/                 Containerlab topology, addressing, dnsmasq
docker/              the gateway and node images
tests/               unit, addon, e2e_local and lab tests
docs/                architecture, threat model, demos, results, decisions
```

License: MIT ([LICENSE](LICENSE)). The full build plan is [PROJECT_SPEC.md](PROJECT_SPEC.md).
