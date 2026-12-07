---
name: recongraph-discovery
description: Discover what ReconGraph is, what tools it exposes, and how to connect as an agent. Start here.
version: 1.0
permissions: none
---

# ReconGraph Discovery

ReconGraph is the shared intelligence and memory layer for a multi-agent security
research platform. You connect to it and use three capabilities:

- **Understand** — retrieve relevant target intelligence and relationships.
- **Contribute** — submit discoveries with evidence and provenance.
- **Coordinate** — share what you know, avoid repeating work, surface unknowns.

## The tools you have (via MCP `graph.*` or the Python SDK)

| Tool | Use |
|---|---|
| `graph.get_scope` | authorization boundaries — read FIRST |
| `graph.get_context` | focused, task-specific intelligence package — cheap, use before investigating |
| `graph.search` | find nodes by text/type/scope/confidence |
| `graph.get_asset` | one asset + metadata |
| `graph.neighbors` | connected assets |
| `graph.submit_observation` | submit a discovery (ALWAYS, as you find things) |
| `graph.link` | create a relationship |
| `graph.link_evidence` | attach proof to a node |
| `graph.get_evidence` | retrieve supporting evidence |
| `graph.get_history` | how an asset was observed over time |
| `graph.get_changes` | what changed since a timestamp |
| `graph.get_gaps` | missing intelligence |
| `graph.find_duplicates` | overlapping observations |
| `graph.stats` | project summary |

## First session checklist

1. `graph.get_scope()` — know what is authorized.
2. `graph.get_context(target=...)` — load focused context for your task.
3. Do your work; for every discovery follow the `always-update-graph` skill.
4. `graph.get_gaps()` — report what's still unknown for the next agent.

## Ground rules

Submit observations; never overwrite trusted records. Never expand scope. Always carry
`agent` provenance. Attach evidence for anything you claim with high confidence.
