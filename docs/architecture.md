# Architecture

How the gateway sits in the lab, what each component does, and how one request moves through it.
The design source is [PROJECT_SPEC.md](../PROJECT_SPEC.md) Section 3. The choices behind it are in
[decisions.md](decisions.md).

## Components

| Component | Runs in | Built with | Job |
|---|---|---|---|
| Data plane | `agw` | nftables, table `inet agw` | Zone firewall, transparent redirect of TCP 443 to mitmproxy, NAT out of `eth0` |
| Inspection proxy | `agw` | mitmproxy 12.3.1 (`mitmdump`, transparent mode on 8080) plus the `agw` addon | TLS decryption, protocol parsing, policy, correlation, events |
| Lab DNS | `agw` | dnsmasq | Lab names, forwarding to Docker's DNS, the query log used for discovery |
| Control CLI | `agw` (called from the host with `docker exec`) | `agwctl` (Typer) | Modes, pins, policy validation, inventory, incidents, state reset |
| Ops agent | `agent1` | a2a-sdk server, MCP SDK client, three brains (scripted, Claude, Ollama) | The agent being protected |
| Unregistered agent and attack actor | `agent2` | `agw-actor` (httpx, MCP SDK, curl) | Discovery target and attack driver |
| MCP servers | `mcp-tickets`, `mcp-kb`, `mcp-weather`, `shadow-mcp` | MCP SDK 2.3.0 on uvicorn with TLS | Tools |
| Partner agent | `partner-agent` | a2a-sdk server and client | External peer with benign and rogue modes |
| Collector | `collector` | Starlette on uvicorn with TLS | Attacker sink |
| Measurement | WSL host | `agw-corpus`, `agw-bench`, `agw-report` | Corpus runs, scoring, latency, report |

## Zones and trust

| Zone | Members | Trust | Notes |
|---|---|---|---|
| corp-tools | `mcp-tickets`, `mcp-kb` | 90 | Internal tools hold the most sensitive data |
| corp-agents | `agent1`, `agent2` | 80 | Agents |
| internet | `mcp-weather`, `partner-agent`, `collector`, `shadow-mcp` | 10 | 203.0.113.0/24 (TEST-NET-3) stands in for the internet |
| mgmt | `agw` `eth0` only | n/a | The path to the real internet (the Anthropic API) and to the WSL host |

DLP and flow rules apply when data moves to a zone with lower trust. A request body moves from the
client to the server; a response body moves from the server to the client.

## Topology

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
                               agw-mgmt bridge 172.20.99.0/24, bridge IP 172.20.99.1
                                                         |
                           WSL2 host: Docker NAT (optional Ollama at 172.20.99.1:11434)
                                                         |
                            Real internet: api.anthropic.com:443 (TLS passthrough only)
```

Every lab link is a /30 point-to-point veth pair. Each node other than the gateway runs with
`network-mode: none`, so `eth1` is its only interface and its only route is a default route
through its `agw` address. The gateway is the only way out.

## Trust: three kinds of TLS

| Kind | Used for | How |
|---|---|---|
| Forward inspection | Outbound calls from the agents and from tool servers | mitmproxy mints a leaf from the SNI, signed by the AGW Forward Trust CA, a subordinate of the lab root with name constraints (DNS `corp.internal` and `example`; IP 10.0.0.0/8, 203.0.113.0/24, 127.0.0.0/8). A leaf for any other name, such as `api.anthropic.com`, fails on the client, so a mistaken decryption breaks loudly |
| Inbound inspection | A2A tasks from the partner to agent1 | The gateway holds agent1's real certificate and key (`certs` option), as an NGFW does for a published server |
| Passthrough | `api.anthropic.com` | `tls_clienthello` sets `ignore_connection`; the gateway sees the SNI and nothing else. It never decrypts this traffic |

Upstream, the gateway verifies each server against the lab root (`ssl_verify_upstream_trusted_ca`).

## mitmdump options

| Option | Value | Why |
|---|---|---|
| `--mode` | `transparent@8080` (lab), `regular@127.0.0.1:18080` (CI) | Lab: redirected by nftables. CI: explicit proxy, no root needed |
| `confdir` | `/var/lib/agw/mitmproxy` | Holds the Forward Trust CA in mitmproxy's format |
| `connection_strategy` | `lazy` | No upstream connection until a request is allowed |
| `upstream_cert` | `false` | Mint from the SNI; never contact a server just to copy its certificate |
| `ssl_verify_upstream_trusted_ca` | the lab root | Upstream servers must chain to it |
| `certs` | `agent1.corp.internal=<agent1-inbound.pem>` | Inbound inspection |
| `body_size_limit` | `8m` | Bounded buffering. `stream_large_bodies` is never set: a streamed body skips the `response` hook |
| `http3` | `false` | TCP only |

## Addon hooks

| Hook | Use |
|---|---|
| `running`, `done` | Load and validate policy, open the event writer, start and stop the inventory saver |
| `http_connect` | Explicit mode: remember the proxy username for the client connection |
| `tls_clienthello` | Read the SNI. Passthrough for permitted LLM endpoints; records the LLM endpoint in the inventory |
| `tls_failed_client` | AGW-TLS-001: the client rejected the minted certificate during the handshake |
| `tls_established_client`, `requestheaders`, `client_disconnected` | AGW-TLS-001 for clients that check the certificate after the handshake (curl 8.18 does): they finish the handshake, send no request and hang up within 5 seconds |
| `request` | Full request inspection and decision. Blocking sets `flow.response`; nothing has gone upstream |
| `server_connect` | Second guard (a denied client never connects upstream); explicit mode applies the address map |
| `responseheaders` | `text/event-stream` responses stream through the SSE inspector, which checks each event |
| `response` | `tools/list` pins and filtering, `tools/call` results (taint, AGW-FLOW-001), agent cards, A2A responses |
| `error` | Proxy-level failures as events |

A hook that raises becomes an AGW-SYS-001 event. The proxy never dies on a bad message.

## Request pipeline

1. Identify the source and its zone: by source IP (transparent mode) or by proxy username
   (explicit mode).
2. Identify the destination: SNI, Host header and original destination IP, resolved against the
   service registry, plus the destination zone.
3. TLS consistency (AGW-TLS-002).
4. Classify the protocol: MCP, A2A JSON-RPC, A2A card fetch, A2A HTTP+JSON, gRPC or other HTTP.
5. Egress (AGW-EGR-001).
6. Protocol rules: AGW-MCP-001, 002, 005, 006 and AGW-A2A-001, 003, 004.
7. Data rules on data moving to lower trust: AGW-DLP-001, AGW-DLP-002.
8. Correlation: extract or stamp the trace id, record where the trace started.
9. Every applicable rule is evaluated and every hit recorded. The action is the strongest one
   configured for the current mode (block > withhold, redact, quarantine > alert > allow).
10. One event per exchange, allowed or not.

## Response pipeline

1. `tools/list`: pins (AGW-MCP-003), poisoning heuristics (AGW-MCP-004), approval of new tools
   (AGW-MCP-002). In enforce mode quarantined and unapproved tools are removed, and so are tools
   the calling agent may not use (agent1 never sees `delete_ticket`).
2. `tools/call` results from a corp-tools server: confidentiality detection, taint records,
   AGW-FLOW-001.
3. Agent Cards: AGW-A2A-002.
4. Responses moving to lower trust: AGW-DLP-001, AGW-DLP-002.
5. SSE: the same checks per event, inside the stream inspector.

## Modes

| Mode | nftables | mitmproxy | Effect |
|---|---|---|---|
| `bypass` | No redirect; the forward chain allows the policy's zone pairs on TCP 443 | Receives nothing | None: the baseline that proves the attacks work |
| `monitor` | Redirect | Decrypts and inspects | Hits become alerts with `agw.would_block`; traffic is unchanged |
| `enforce` | Redirect | Decrypts and inspects | Actions apply |

`agwctl mode <mode>` writes the mode file and loads the matching nftables table; the addon reads
the mode file at most once a second.

## Packet walk 1: agent1 calls `kb.read_doc`

```
agent1 (10.10.1.2)            agw (eth1 10.10.1.1, mitmproxy :8080)               mcp-kb (10.20.2.2)
  | DNS A kb.corp.internal ----> dnsmasq answers 10.20.2.2                                 |
  | SYN 10.20.2.2:443 ---------> nft prerouting: redirect to :8080                        |
  | ClientHello SNI kb.corp.internal -> mitmproxy mints a leaf (AGW Forward Trust CA)     |
  | verifies chain to AGW Lab Root (trusted)                                              |
  | POST /mcp  Mcp-Method: tools/call  Mcp-Name: read_doc  _meta.traceparent T  ------->  |
  |                      addon: headers match body? agent1 may call kb.read_doc? allow    |
  |                      upstream TLS from 10.20.2.1, verify kb cert (Services CA, Root) ->|
  |                      <------------------------------ 200 application/json result ---- |
  |                      addon: CONFIDENTIAL marker and canary found: taint(agent1, T)    |
  | <-- 200 result (trace T started inside, so FLOW-001 does not apply) --------          |
```

## Packet walk 2: an inbound A2A task from the partner

```
partner-agent (203.0.113.6)      agw (eth6 203.0.113.5, mitmproxy)                agent1 (10.10.1.2)
  | POST / SendMessage, SNI agent1.corp.internal -> redirect :8080                          |
  | gateway presents agent1's REAL certificate (inbound inspection)                         |
  | addon: fieldops is a registered peer, no injection markers, version 1.0                 |
  |        replace traceparent with T, record origin(T) = internet  -------------------->   |
  |                                               executor reads header T, starts span T    |
  |                     <---- MCP tools/call kb.read_doc (_meta.traceparent T) -----------  |
  |                     kb returns a CONFIDENTIAL document                                  |
  |                     addon: origin(T) is internet, result is confidential                |
  |                     enforce: replace result with isError "withheld by AGW-FLOW-001"     |
  |                     ----> 200 isError result ------------------------------------->     |
  |                     <---- 200 SendMessage result (no confidential data) ------------    |
  | <-- reply; incident(T): 3 steps, outcome contained                                      |
```

Boundary stamping is what makes this work: the gateway replaces the partner's `traceparent`, so
an outside party cannot pick or reuse a trace id, and agent1 carries the stamped id into the MCP
`_meta` of every tool call made for that task.

## CI mode: the same gateway without Docker

GitHub runners have no Containerlab and no root, so CI runs the lab as local processes
(`src/agw/corpus/backends/local.py`, `tests/e2e_local/`):

1. `agw-pki` writes a fresh lab PKI into a temp directory.
2. Each service listens on 127.0.0.1 with its real lab certificate: tickets 18441, kb 18442,
   weather 18443, shadow 18444, collector 18445, partner 18446, agent1 18447.
3. `mitmdump --mode regular@127.0.0.1:18080 --set proxyauth=any` runs the same addon with the
   `ci` base profile (`policy/profiles/ci.yaml`): identity comes from the proxy username, and an
   address map sends each lab `host:443` to its local port.
4. Every process that calls out gets `HTTPS_PROXY=http://<node>:x@127.0.0.1:18080` with its own
   node name, and `SSL_CERT_FILE` pointing at the lab root.

Events keep the lab view: the source zone comes from the named node, the destination IP from the
lab addressing, so the same rules and the same scorer apply. What CI cannot prove is listed in
the [threat model](threat-model.md#what-ci-cannot-prove).
