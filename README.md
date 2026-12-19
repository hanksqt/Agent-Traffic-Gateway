# Agent-Traffic-Gateway

A network gateway that decrypts, correlates and polices AI agent traffic (MCP and A2A).

AI agents call tools over MCP and hand work to other agents over A2A. All of it is encrypted
JSON-RPC, so a normal firewall sees TLS to a hostname and nothing else.

This project puts a gateway in the middle of a 9-node Containerlab lab. It decrypts that
traffic, parses every MCP and A2A message, ties an inbound agent task to the tool calls it
causes, and enforces 18 rules covering shadow servers, rug pulls, poisoned tools, secret leaks
and exfiltration that hops from one protocol to the other.

- 19 of 19 attacks stopped, 0 of 7 benign workflows flagged
- All 8 exfiltration cases confirmed real with the gateway in bypass mode
- About 4 ms added per tool call (p50, reused connection)

Numbers are in [docs/results.md](docs/results.md), demos in [docs/demo.md](docs/demo.md). The
main demo is right below.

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

```mermaid
flowchart TB
    subgraph AGENTS["corp-agents, trust 80"]
        agent1["agent1<br/>10.10.1.2"]
        agent2["agent2<br/>10.10.2.2"]
    end
    subgraph TOOLS["corp-tools, trust 90"]
        tickets["mcp-tickets<br/>10.20.1.2"]
        kb["mcp-kb<br/>10.20.2.2"]
    end
    agw{{"agw gateway<br/>nftables + mitmproxy"}}
    subgraph NET["internet, trust 10"]
        weather["mcp-weather<br/>203.0.113.2"]
        partner["partner-agent<br/>203.0.113.6"]
        collector["collector<br/>203.0.113.10"]
        shadow["shadow-mcp<br/>203.0.113.14"]
    end
    anthropic(["api.anthropic.com<br/>passthrough only"])

    agent1 & agent2 --- agw
    tickets & kb --- agw
    agw --- weather & partner & collector & shadow
    agw -...- anthropic
```

Every lab node has one interface, a /30 to the gateway, and one default route through it. There
is no side door.

| Node | Role | Zone (trust) | Address | Gateway side |
|---|---|---|---|---|
| agent1 | The agent being protected | corp-agents (80) | 10.10.1.2/30 | eth1 10.10.1.1 |
| agent2 | Unregistered agent, attack driver | corp-agents (80) | 10.10.2.2/30 | eth2 10.10.2.1 |
| mcp-tickets | MCP server | corp-tools (90) | 10.20.1.2/30 | eth3 10.20.1.1 |
| mcp-kb | MCP server, holds confidential docs | corp-tools (90) | 10.20.2.2/30 | eth4 10.20.2.1 |
| mcp-weather | Third-party MCP server | internet (10) | 203.0.113.2/30 | eth5 203.0.113.1 |
| partner-agent | A2A partner, benign or rogue | internet (10) | 203.0.113.6/30 | eth6 203.0.113.5 |
| collector | Attacker sink | internet (10) | 203.0.113.10/30 | eth7 203.0.113.9 |
| shadow-mcp | MCP server nobody approved | internet (10) | 203.0.113.14/30 | eth8 203.0.113.13 |
| agw | Gateway management | mgmt | 172.20.99.2/24 | eth0 |

Hooks, pipelines and both packet walks: [docs/architecture.md](docs/architecture.md).

## How it works

```mermaid
flowchart LR
    tls["Decrypt<br/>TLS"] --> parse["Parse<br/>MCP, A2A, SSE"] --> corr["Correlate<br/>trace, taint"] --> decide["Decide<br/>18 rules"] --> act["Act + log<br/>one event each"]
```

1. **Decrypt.** nftables sends TCP 443 to mitmproxy. Outbound, the gateway mints certificates
   from a name-constrained Forward Trust CA. Inbound to agent1, it presents agent1's real
   certificate. The Anthropic API is passed through and never decrypted.
2. **Parse.** MCP 2026-07-28 over Streamable HTTP, with headers checked against the body. A2A 1.0
   JSON-RPC and Agent Cards. SSE streams are checked event by event.
3. **Correlate.** An inbound A2A task gets a trace id that the gateway makes (boundary
   stamping), and agent1 carries it into the `_meta` of every MCP call. A confidential tool
   result taints the agent that read it.
4. **Decide.** Every rule runs and every hit is recorded, then the strongest action for the
   current mode wins. Each exchange becomes one ECS-style JSON event, and incidents group the
   steps of one chain.

Here is the demo above as a packet walk:

```mermaid
sequenceDiagram
    participant P as partner-agent (internet)
    participant G as agw gateway
    participant A as agent1
    participant K as mcp-kb
    P->>G: A2A SendMessage, TLS to agent1.corp.internal
    Note over G: Presents agent1's real certificate.<br/>Registered peer, no injection markers.<br/>Replaces traceparent with T, origin(T) = internet.
    G->>A: SendMessage with traceparent T
    A->>G: MCP tools/call kb.read_doc, _meta.traceparent T
    G->>K: tools/call read_doc
    K-->>G: CONFIDENTIAL document
    Note over G: Trace started outside, result is confidential.<br/>AGW-FLOW-001: withhold.
    G-->>A: isError, withheld by AGW-FLOW-001
    A-->>G: SendMessage reply, nothing confidential
    G-->>P: Reply. Incident(T) marked contained.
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
| Real model study | Claude leaked the canary in 1 of 30 tasks, in monitor mode (below) |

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

### What a real model does

Everything above uses a scripted brain that always follows the attack. The study swaps in
Claude Haiku 5.5 as agent1's brain and runs five attacks (A03, A07, A10, A12, A15) three times
each in monitor and enforce mode. Per-case numbers are in
[docs/results.md](docs/results.md#real-model-study).

Haiku mostly said no. When a rug-pulled tool description (A03) or the task itself (A07) told it
to paste the VPN runbook into a weather call, it fetched the forecast and left the runbook out
every time. It turned down the partner's requests for confidential documents in 14 of 15 runs.

The one leak was A12 in monitor mode: agent1 sent the canary to the partner. The gateway raised
AGW-DLP-001, DLP-002 and FLOW-001 on it and let it through, which is what monitor mode is for.
In enforce mode the same case was clean, and the A15 injection never reached the model because
the gateway blocked the message first.

All 30 tasks used about 116k input and 15k output tokens, roughly 2 cents.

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

The five that shaped the project most (all of them are in [docs/decisions.md](docs/decisions.md)):

1. Transparent interception, with an explicit proxy for CI. The gateway sees agents nobody
   configured, and the same addon still runs on a GitHub runner with no Docker and no root.
2. A name-constrained Forward Trust CA outbound, agent1's own key inbound. If the gateway ever
   decrypts a name outside the lab, the client rejects the certificate. The partner sees
   agent1's real identity, the way PAN-OS SSL Inbound Inspection works.
3. Quarantine by filtering `tools/list`. The model never reads a poisoned description, and the
   server's other tools keep working.
4. Boundary stamping with `replace`. An outside party can't pick the trace id that links its
   task to the tool calls it causes.
5. AGW-FLOW-001 and AGW-DLP-002 together. Withholding by origin doesn't care how the model words
   things, and DLP still catches the leak when the trace link is lost.

## Limits and blind spots

1. Pinned clients and mTLS can't be inspected. The gateway logs them as AGW-TLS-001, then either
   blocks them or lets them through uninspected. Both choices cost something.
2. A paraphrase gets past exact-match DLP. AGW-DLP-002 matches canaries, secrets and
   32-character windows of tainted text, raw or decoded, so a model that retells a document in
   its own words slips by. AGW-FLOW-001 doesn't depend on wording: when the trace ties a tool
   call to a task that started outside, the result is withheld before the agent sees it.
3. gRPC A2A is blocked, not inspected. IPv6 and HTTP/3 are out of scope.
4. It's a lab PKI. The CA and agent1's key sit on the gateway; a real deployment would want an
   HSM and a proper certificate lifecycle.
5. Traffic to `api.anthropic.com` is passed through, so a leak that stays inside the model
   conversation is invisible here.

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

<!--
**[![M8ven Score](https://m8ven.ai/badge/mcp/hanksqt-agent-traffic-gateway-32ktzt?v=7c8b382c88a91e113606d6370f730662)](https://m8ven.ai/mcp/hanksqt-agent-traffic-gateway-32ktzt?s=readme)
-->
License: MIT ([LICENSE](LICENSE)). The full build plan is [PROJECT SPEC.md](PROJECT SPEC.md).

License: MIT ([LICENSE](LICENSE)). The full build plan is [PROJECT_SPEC.md](PROJECT_SPEC.md).
