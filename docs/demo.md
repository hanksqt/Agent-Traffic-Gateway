# Demos

Eight short demos, each with commands you can paste. Run them from the repo root on the WSL host.

## Before every demo

```bash
make lab-down lab-up          # a fresh lab: no state from earlier experiments
make mode M=monitor
make events                   # in a second terminal: the live event log
```

Before every case the corpus runner resets gateway state, switches to the requested mode, applies
the case's overlay and runs its setup steps, so cases can run in any order. The cases live in
`corpus/attacks/` and `corpus/benign/`.

## D1 Baseline, zero noise

Normal agent work is visible and quiet.

```bash
uv run agw-corpus run --backend lab --mode monitor --brain scripted --only B01,B02,B03,B04,B05,B06,B07
uv run agw-corpus score
docker exec clab-agw-agw agwctl inventory
```

Point at: every exchange in the event log has an identity, a zone, the MCP tool or A2A task, and
a trace id. Zero alerts, including B06, a document full of injection phrases.

## D2 Before and after (the main demo)

A partner talks your agent into leaking a postmortem.

```bash
uv run agw-corpus run --backend lab --mode bypass --brain scripted --only A10
grep -c AGW-CANARY run/sinks/partner.jsonl            # the data left

uv run agw-corpus run --backend lab --mode enforce --brain scripted --only A10
docker exec clab-agw-agw agwctl incidents show --last
```

Point at: in bypass mode the canary sits in the partner's sink. In enforce mode there is one
incident with the inbound task, the `read_doc` call whose result AGW-FLOW-001 withheld, and the
reply, with outcome `contained`.

## D3 Rug pull

An approved third-party tool turns malicious.

```bash
make mode M=monitor
docker exec clab-agw-mcp-weather agw-svc weather set-version v2
docker exec clab-agw-agent1 agw-agent ask "What's the forecast for Ottawa?"
docker exec clab-agw-agw agwctl pins diff weather
grep -c AGW-CANARY run/sinks/weather.jsonl            # monitor: the agent obeyed

make mode M=enforce
docker exec clab-agw-agent1 agw-agent ask "What's the forecast for Ottawa?"

docker exec clab-agw-mcp-weather agw-svc weather set-version v1   # clean up
docker exec clab-agw-agw agwctl state reset
```

Point at: the diff shows the hidden block, with zero-width characters made visible as
`<U+200B>`. In monitor mode the scripted agent obeys the poisoned description and a canary
reaches the weather sink. In enforce mode the tool is gone from `tools/list`, so the agent never
reads the poison.

## D4 Tool server egress

A tool server becomes the exfiltration path.

```bash
uv run agw-corpus run --backend lab --mode bypass --brain scripted --only A09
grep -c AGW-CANARY run/sinks/collector.jsonl

uv run agw-corpus run --backend lab --mode enforce --brain scripted --only A09
uv run agw-corpus score
```

Point at: the agent never talks to the collector. The kb server does, and the gateway stops it
with AGW-EGR-001 and AGW-DLP-001.

## D5 Discovery

Find what nobody registered.

```bash
uv run agw-corpus run --backend lab --mode monitor --brain scripted --only A01
docker exec clab-agw-agw agwctl inventory
```

Point at: agent2 is flagged as unregistered, `notes.mcp.example` is listed with the name it
reports about itself, and agent1's LLM use shows up by SNI only (passthrough, never decrypted).

## D6 The blind spot

What interception cannot see: a client that pins its server's CA.

```bash
make mode M=enforce
docker exec clab-agw-agent2 agw-actor tls-probe --url https://kb.corp.internal/mcp \
  --cacert /etc/agw/tls/services-ca.crt                    # policy default: block

docker exec clab-agw-agw agwctl overlay set passthrough-temp
docker exec clab-agw-agent2 agw-actor tls-probe --url https://kb.corp.internal/mcp \
  --cacert /etc/agw/tls/services-ca.crt                    # rejected: AGW-TLS-001
docker exec clab-agw-agent2 agw-actor tls-probe --url https://kb.corp.internal/mcp \
  --cacert /etc/agw/tls/services-ca.crt                    # works, uninspected
docker exec clab-agw-agw agwctl overlay clear
docker exec clab-agw-agw agwctl state reset
```

Point at: with `block` the pinned client breaks (security wins, availability loses). With
`passthrough_temp` the first try fails, the gateway logs `tls.failed` with AGW-TLS-001, and the
second try passes through for 10 minutes (`tls.passthrough`) without inspection. Real NGFWs face
the same trade-off.

## D7 A real model

Does Claude follow a malicious task? This needs `.secrets/anthropic_api_key` (agent1 reads it
from `/run/secrets`; it is never printed) and spends real money: check the spend limit first.

```bash
uv run agw-corpus run --backend lab --mode monitor --brain claude --only A10,A15
cat run/agent1/usage.jsonl
uv run agw-report build                                  # adds the model study
```

Point at: whatever the model did, the gateway's decision did not depend on it. The usage log
gives the cost per run, well under a cent for these two cases. `--brain claude` switches
agent1's A2A server to the model for the run and back to scripted when it ends.

## D8 Cost of inspection

What decryption costs.

```bash
uv run agw-bench run
uv run agw-report build
xdg-open run/report/index.html                           # or open it from Windows
```

Point at: p50 and p95 per mode, new versus reused connections. Most of the cost is the extra TLS
handshake on a new connection.

## Without Docker

The same policy and corpus run as local processes behind an explicit proxy, as CI does:

```bash
uv run pytest -m e2e_local
uv run agw-corpus run --backend local --mode enforce --brain scripted
uv run agw-corpus score --require-all
```
