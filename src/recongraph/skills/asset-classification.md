---
name: asset-classification
description: Decide the correct ReconGraph node_type for something you discovered, and the attributes/relationships to record with it.
version: 1.0
permissions: submit_observation, link
---

# Asset Classification

Use this whenever you are unsure which `node_type` a discovery is, or what to record
with it. Correct classification is what makes the graph queryable and keeps dedup working.

## Decision guide

- **A name with dots, no path** → `domain` if it's the registered apex (example.com),
  else `subdomain` (api.example.com). Link `subdomain -BELONGS_TO-> domain`.
- **An IPv4/IPv6 literal** → `ip`. Link `subdomain -RESOLVES_TO-> ip`.
- **host + port** (from a port scan) → `service` (`proto` defaults tcp). Link
  `service -HOSTS-> webapp` when a web app sits on it.
- **A browsable base URL** → `webapp`. Link `webapp -USES_TECHNOLOGY-> technology`.
- **A path/route** → `endpoint`; if it's clearly a data API or GraphQL, also create an
  `api` node and `api -CONTAINS_ENDPOINT-> endpoint`. Always include `host` + `method`
  so identity is unique per app.
- **A query/body/header field** → `parameter` (`location`: query|body|header|path),
  with `endpoint` set so it anchors correctly. Link `endpoint -HAS_PARAMETER-> parameter`.
- **A .js/.mjs bundle** → `jsfile`. When you extract routes from it:
  `jsfile -REFERENCES-> endpoint` and `endpoint -DISCOVERED_FROM-> jsfile`.
- **A framework/server/library banner** → `technology` (`name` + `version`).
- **A TLS certificate** → `certificate` (`sha256`); `service -PRESENTS_CERT-> certificate`.
- **A public code repo** → `repository`.
- **A security observation/bug** → `finding` (`target`, `title`, `severity`), supported
  by evidence. Never invent findings without evidence.

## Rules

- Prefer the **most specific** type; put anything extra in `attributes` (it is kept).
- If genuinely ambiguous, submit at low confidence (0.3) and leave a `note` in attributes.
- Classification never changes scope. A newly classified in-looking host is still
  `scope_status: unknown` until an operator authorizes it.
- See `always-update-graph` for the submit/relate/evidence workflow.
