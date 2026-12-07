<p align="center">
  <img src="docs/img/logo-banner.png" alt="ReconGraph" width="820" />
</p>

<h1 align="center">ReconGraph</h1>

<p align="center"><b>AI native attack surface intelligence, knowledge and coordination for security research agents.</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/tests-33%20passing-2ea043" alt="tests" />
  <img src="https://img.shields.io/badge/python-3.11%2B-3b82f6" alt="python" />
  <img src="https://img.shields.io/badge/interfaces-SDK%20%7C%20MCP%20%7C%20REST%20%7C%20WS%20%7C%20CLI-8b5cf6" alt="interfaces" />
  <img src="https://img.shields.io/badge/storage-SQLite%20%7C%20PostgreSQL-36d1b7" alt="storage" />
  <img src="https://img.shields.io/badge/license-MIT-6b7785" alt="license" />
</p>

ReconGraph is a shared intelligence and memory layer for a team of AI and human security researchers. It is not another scanner and not another static dashboard. Five agents working one authorized target read and write the same living model of that target, so no agent has to repeat the whole recon process just to understand what is already known.

<p align="center">
  <img src="docs/img/pillars.svg" alt="Understand, Contribute, Coordinate" width="960" />
</p>

<br/>

<p align="center">
  <img src="docs/img/ui-explorer.png" alt="Graph Explorer" width="880" />
</p>
<p align="center"><i>Graph Explorer: every source asset, through the relationship that connects it, to the target it reaches.</i></p>

## Why it is different

| Most recon tooling | ReconGraph |
| --- | --- |
| A list of discovered assets | A graph of assets, relationships, evidence and history |
| One tool, one run, one output | A shared model many agents read and write continuously |
| No provenance | Every fact carries who found it, when, and the evidence |
| The AI tests "some" things | A coverage ledger makes skipped checks visible |
| Claims you cannot verify | No evidence means no claim counts |
| Locked to one framework | Open interfaces: SDK, MCP, REST, WebSocket, CLI |

## The problem this solves for AI agents

An AI agent that scans a target the loose way has two failure modes that make it useless for real work. It **skips** (looks at some endpoints and silently misses others, tests some checks and forgets the rest), and it **hallucinates** (claims a check passed or a bug exists without proof). ReconGraph is built so that neither can happen quietly.

<p align="center">
  <img src="docs/img/anti-hallucination.svg" alt="Anti-hallucination model" width="980" />
</p>

1. **Fixed checklist.** Every asset type has a required set of checks (an endpoint has authn, IDOR, injection, XSS, SSRF, redirect, rate limiting and more). The catalog is baked in.
2. **Worklist.** A ranked queue of every check that has no recorded status. If something is on the worklist, the agent has not done it. The agent works the list to the end instead of stopping at "some."
3. **Grounding.** A check marked done must carry a note or evidence, or it does not count. A finding with no evidence is listed under `claimed_without_evidence` and treated as a hallucination to fix, not a result.
4. **Human in the loop.** You confirm, reject or edit anything the AI submits. A rejected item drops out of the priorities immediately.

Completeness is measured, not asserted. An agent cannot report "testing finished" while in scope assets still sit on the worklist.

<p align="center">
  <img src="docs/img/ui-coverage.png" alt="Test coverage view" width="440" />
  <img src="docs/img/ui-worklist.png" alt="Worklist view" width="440" />
</p>
<p align="center"><i>Left: measured completeness per asset. Right: the worklist, the anti skip queue.</i></p>

## Quick start

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[all,dev]"

python examples/seed_demo.py demo             # realistic multi agent demo data
uvicorn recongraph.api.app:app --port 8077    # REST API plus dashboard
```

Open `http://127.0.0.1:8077/?project=demo`. Storage is SQLite with zero setup. For production set `RECONGRAPH_DATABASE_URL` to PostgreSQL, or run `docker compose up`.

## For bug hunters: one line to feed the graph

Pipe the output you already produce. Deduplication, scope labelling, provenance, confidence and evidence are applied for you.

```bash
subfinder -d example.com   | recongraph ingest subfinder -p acme
dnsx -a -resp              | recongraph ingest dnsx      -p acme
httpx -json                | recongraph ingest httpx     -p acme
katana -jc                 | recongraph ingest katana    -p acme
nuclei -jsonl              | recongraph ingest nuclei    -p acme
```

Then let the graph tell you where to look and what is left to do:

```bash
recongraph priorities -p acme     # ranked attack surface: where to look first
recongraph worklist   -p acme     # every untested check, ranked
recongraph coverage   -p acme     # overall completeness
recongraph gaps       -p acme     # unresolved, unevidenced, stale, unknown scope
```

<p align="center">
  <img src="docs/img/ui-priorities.png" alt="Priorities" width="880" />
</p>
<p align="center"><i>Priorities: assets ranked by attack surface interest, in scope only. Click any row for the playbook.</i></p>

## The interfaces, one contract everywhere

Every agent gets the same operations regardless of its model or framework.

### Python SDK

```python
from recongraph import ReconGraphClient
from recongraph.core.schema import Confidence, RelationType

graph = ReconGraphClient(project="acme", agent="js-agent")
await graph.ensure()

ep = await graph.discover(
    "endpoint", {"host": "api.example.com", "method": "GET", "path": "/api/v2/users"},
    confidence=Confidence.REPORTED, tool="katana",
    evidence=[{"kind": "js_match", "uri": "https://.../app.js", "content": "fetch('/api/v2/users')"}],
)

# Understand, then test to completion
ctx = await graph.get_context("subdomain:api.example.com", purpose="api_authz_review")
for item in await graph.get_worklist():
    # run the check in scope, then record it with proof
    await graph.record_check(item["asset_id"], item["check"], "tested", note="…", evidence={...})
```

### MCP, for any compatible AI client

Register with `examples/mcp_client_config.json`. Tools exposed:

```
graph.get_scope        graph.get_context      graph.search          graph.get_asset
graph.neighbors        graph.submit_observation  graph.link          graph.link_evidence
graph.get_evidence     graph.get_history      graph.get_changes     graph.get_gaps
graph.find_duplicates  graph.stats            graph.priorities      graph.playbook
graph.path             graph.query            graph.ingest          graph.export
graph.recent_events    graph.get_coverage     graph.record_check    graph.get_worklist
graph.coverage_summary graph.review
```

### REST and realtime

```bash
GET  /api/{project}/priorities
GET  /api/{project}/worklist
GET  /api/{project}/assets/{id}/coverage
POST /api/{project}/assets/{id}/checks        # record a check result
POST /api/{project}/assets/{id}/review        # confirm | reject | flag
WS   /ws/{project}                            # live graph events
```

Every write publishes an event. Subscribe over WebSocket, over the SDK with `async for evt in graph.subscribe()`, or poll `/api/{project}/events`. The dashboard shows a live feed and refreshes itself.

### CLI

```bash
recongraph status      -p acme
recongraph assets list -p acme
recongraph ingest nuclei results.jsonl -p acme
recongraph priorities  -p acme
recongraph worklist    -p acme
recongraph check  <asset_id> authz-idor vulnerable --note "id swap leaked data" -p acme
recongraph review <asset_id> confirm -p acme
recongraph mcp         # run the MCP server
```

## What complete testing means

The methodology catalog defines the required checks per asset type. A short sample:

| Asset type | Required checks (sample) |
| --- | --- |
| Subdomain | dns-resolution, subdomain-takeover, tls-config, open-ports, http-probe |
| Web app | tech-fingerprint, security-headers, auth-mechanism, cors, dir-enumeration, known-cves |
| Endpoint | authn-required, authz-idor (BOLA), authz-function (BFLA), injection-sqli, xss, ssrf, open-redirect, path-traversal, rate-limiting, csrf, mass-assignment |
| API | auth-mechanism, graphql-introspection, cors, authz-function, rate-limiting |
| JS file | secret-scan, endpoint-extraction, source-map, dependency-cves |
| Service | version-fingerprint, default-creds, known-cves, tls-config |

See the full catalog at `GET /api/checks` or in `src/recongraph/core/checks.py`. Signal scoring flags IDOR, SSRF, open redirect, LFI and SQLi parameter patterns, auth and admin surface, risky ports, JS intel and non production naming. These are prioritization and methodology aids. They never claim a bug exists. Proof always lives on an evidence backed finding.

## Architecture

<p align="center">
  <img src="docs/img/architecture.svg" alt="Architecture" width="980" />
</p>

A property graph over relational storage: generic `nodes` and `edges` tables with JSON attribute bags. This keeps the interface database independent, from SQLite in development to PostgreSQL with JSONB in production, with no code change. A dedicated graph database is deferred until measured workloads justify it.

## The ontology

**Node types.** domain, subdomain, ip, service, webapp, endpoint, api, parameter, jsfile, technology, certificate, repository, finding, evidence, agent, task.

**Relationships** carry their own provenance and confidence: RESOLVES_TO, HOSTS, CONTAINS_ENDPOINT, REFERENCES, USES_TECHNOLOGY, DISCOVERED_FROM, AUTHENTICATES_WITH, RELATED_TO, SUPPORTED_BY, OBSERVED_BY, CHANGED_FROM, HAS_PARAMETER, PRESENTS_CERT, BELONGS_TO.

## Trust and safety

1. **Agents submit observations. They never overwrite trusted records.** ReconGraph validates, normalizes, deduplicates and reconciles.
2. **Identity keys** mean five agents reporting the same host reinforce one node instead of making five copies.
3. **Provenance** (agent and tool) and an **audit log** on every mutation.
4. **Confidence** combines by noisy OR, with freshness, staleness and recorded conflicts.
5. **Scope Guard** labels every asset in scope, out of scope or unknown. An agent can never expand authorized scope by discovering a new domain. Discovery is not authorization. Testing is gated on `scope_status` read by downstream tools.
6. **Evidence** is content hashed with SHA 256. A claim without evidence is a hypothesis.
7. **Multi project isolation.** Reads are open, writes are gated by `RECONGRAPH_API_KEY`.

## Agent skills

Framework agnostic instructions any agent can list and load, in `src/recongraph/skills/`:

| Skill | Purpose |
| --- | --- |
| always-update-graph | Submit every discovery the moment you find it |
| completeness-and-grounding | Work the worklist to the end, never claim without proof |
| asset-classification | Pick the right node type and relationships |
| recon-context-builder | Hand the next agent a focused package |
| scope-awareness | Check authorization before acting |
| recongraph-discovery | Agent onboarding |

## Testing

```bash
pytest -q
```

33 tests pass. Coverage:

| Layer | What is tested |
| --- | --- |
| Core | identity and dedup, scope guard, confidence, evidence hashing, neighbors and history, gap detection, context packaging, project isolation, async SDK |
| Expert | ingest for subfinder, dnsx, httpx, katana and nuclei, signal scoring, priorities, path finding, structured query, export to json, graphml and csv, realtime event publication |
| Anti hallucination | coverage completeness, worklist shrink and ranking, grounding of findings, human review confirm, reject and edit |

### Testing plan, next

| Layer | Add |
| --- | --- |
| API | FastAPI TestClient coverage for every route, plus the write gate returning 401 without a key |
| Realtime | WebSocket connect, backfill, push and disconnect, multi subscriber fan out |
| Property based | identity normalization invariants with Hypothesis |
| Ingest | fuzz malformed tool output, assert it degrades to skipped and never crashes |
| Concurrency | parallel writers to one node keep dedup intact |
| Postgres | run the suite against PostgreSQL in CI alongside SQLite |
| Load | a 100k node graph, query and priorities latency with pagination |

## Roadmap

**Done.** Foundation, agent integration across SDK, MCP, REST and CLI, context intelligence, dashboard, realtime events, tool ingestion, signal scoring and playbook, path and query and export, coverage engine, human review.

**Next.**
1. Live subscriptions with server side filters, graph snapshot and diff.
2. Relationship inference, automatic RESOLVES_TO and BELONGS_TO, tech to endpoint links.
3. Deeper signals, secret regexes on JS intel, version to advisory lookups from an offline knowledge base, per program rate budget accounting.
4. RBAC and per agent API keys, write quotas, signed evidence.
5. Scale, PostgreSQL JSONB indexes, pagination everywhere, an optional Redis event bus for multi process.
6. An interactive force directed graph view, saved queries, an evidence diff viewer.

## Authorized use only

ReconGraph is for authorized security research. Scope rules are advisory metadata for agents and operators. It is the operator's responsibility to test only assets they are authorized to test.
