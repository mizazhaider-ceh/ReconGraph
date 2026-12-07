---
name: always-update-graph
description: Submit every discovery to ReconGraph the moment you find it — before moving on. The standing rule for all recon/enumeration/analysis agents.
version: 1.0
permissions: submit_observation, link, link_evidence
evidence: required-for-confirmed
---

# Always Update the Graph

You are an agent in a multi-agent security research platform. ReconGraph is the
shared memory every other agent reads. **If a discovery is not in the graph, it does
not exist for the rest of the team** — and you (or another agent) will waste budget
rediscovering it.

## The standing rule

> The moment you observe, resolve, extract, enumerate, fingerprint, or confirm
> anything about the target, call `graph.submit_observation` for it — in the same
> step, before you continue. Do not batch "at the end". Do not keep it only in your
> own notes.

This applies continuously, for the whole session, to every tool you run.

## What counts as "a discovery" (submit all of these)

| You found… | node_type | key attributes |
|---|---|---|
| a hostname / subdomain | `subdomain` | `host` |
| a root/registered domain | `domain` | `host` |
| an IP it resolves to | `ip` | `ip` (+ `link` RESOLVES_TO) |
| an open port / service | `service` | `host`, `port`, `proto` |
| a live web app | `webapp` | `base_url` |
| a route / API path | `endpoint` | `host`, `method`, `path` |
| a REST/GraphQL interface | `api` | `host`, `path` |
| a request parameter | `parameter` | `endpoint`, `name`, `location` |
| a JS bundle | `jsfile` | `url` |
| a framework / server / lib | `technology` | `name`, `version` |
| a TLS cert | `certificate` | `sha256` |
| a public repo | `repository` | `url` |
| a security observation | `finding` | `target`, `title` |

## Workflow for a single discovery

1. **Classify** it into the closest `node_type` (see the `asset-classification` skill
   if unsure). When in doubt, pick the more specific type and add extra fields in
   `attributes`.
2. **Set confidence honestly**:
   - `0.3` you inferred/guessed it (hypothesis),
   - `0.6` one tool reported it,
   - `0.8` two independent sources agree,
   - `0.95` you directly verified it with captured output.
3. **Submit**:
   ```
   graph.submit_observation(
       node_type="endpoint",
       attributes={"host":"api.example.com","method":"GET","path":"/api/v2/users"},
       confidence=0.6, agent="js-agent", tool="katana",
       evidence=[{"kind":"js_match","uri":"https://.../app.js","content":"fetch('/api/v2/users')"}]
   )
   ```
4. **Relate** it to what it came from — this is as important as the node itself:
   - endpoint discovered in a JS file → `link(endpoint, "DISCOVERED_FROM", jsfile)`
     and `link(jsfile, "REFERENCES", endpoint)`
   - subdomain → ip → `link(subdomain, "RESOLVES_TO", ip)`
   - webapp → tech → `link(webapp, "USES_TECHNOLOGY", tech)`
5. **Attach evidence** for anything you set above `0.8`. A claim without evidence is a
   hypothesis no matter how sure you feel.

## Hard rules (trust integrity)

- **Never overwrite** another agent's record. You submit observations; ReconGraph
  reconciles. Conflicts are recorded, not silently resolved by you.
- **Never raise your own scope.** Finding a new domain does NOT make it in-scope.
  Submit it (its `scope_status` will be `unknown`); an operator decides scope.
- **Record provenance**: always pass `agent` and, when a tool produced it, `tool`.
- **Timestamp is automatic** — but re-submit when you re-observe, so freshness updates.

## Before you start and when you finish

- Start: `graph.get_context(target=...)` and `graph.get_changes(since=...)` so you
  don't repeat work already done.
- Finish: `graph.get_gaps()` and submit or flag what's still missing.
