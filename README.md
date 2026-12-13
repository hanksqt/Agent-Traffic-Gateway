# Agent-Traffic-Gateway

A network gateway that decrypts, inspects, correlates and polices AI agent traffic (MCP 2026-07-28 and A2A 1.0) inside a Containerlab lab on WSL2. It sits between agents, MCP servers and A2A partners, sees every JSON-RPC message, and blocks shadow servers, poisoned tool definitions, data exfiltration and cross-protocol attack chains.

**Status: work in progress.** The build follows the phases in [PROJECT_SPEC.md](PROJECT_SPEC.md).
