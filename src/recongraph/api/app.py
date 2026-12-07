"""ReconGraph REST API + web dashboard host.

    uvicorn recongraph.api.app:app --port 8077
    (or)  python -m recongraph.api.app

Security posture:
  * Reads are open by default; writes (observations/links/scope) require the
    X-API-Key header to match RECONGRAPH_API_KEY when that env var is set.
  * All DB access goes through the ORM (parameterized) — no string-built SQL.
  * Every mutation is provenance-stamped and written to the audit log.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

try:
    from fastapi import Depends, FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
    from fastapi.responses import FileResponse, PlainTextResponse
    from fastapi.staticfiles import StaticFiles
    from pydantic import BaseModel
except ImportError as e:  # pragma: no cover
    raise SystemExit("API needs FastAPI: pip install 'recongraph[api]'") from e

from recongraph.config import settings
from recongraph.context.builder import ContextBuilder
from recongraph.core.events import bus
from recongraph.core.graph import GraphError, GraphStore
from recongraph.core.query import export_graph, find_path, structured_query
from recongraph.core.schema import node_types, relation_types
from recongraph.ingest import SUPPORTED as INGEST_TOOLS, ingest as ingest_tool
from recongraph.skills import list_skills, load_skill

WEB_DIR = Path(__file__).parent.parent / "web"

store = GraphStore()
ctx = ContextBuilder(store)

app = FastAPI(title="ReconGraph", version="0.1.0",
              description="AI-native attack-surface intelligence & agent coordination")


# ---- auth (write gate) ------------------------------------------------------
def require_write(x_api_key: str | None = Header(default=None)) -> None:
    if settings.api_key and x_api_key != settings.api_key:
        raise HTTPException(status_code=401, detail="invalid or missing X-API-Key")


def _ensure(project: str) -> str:
    store.ensure_project(project)
    return project


def _guard(fn, *a, **k) -> Any:
    try:
        return fn(*a, **k)
    except GraphError as e:
        raise HTTPException(status_code=400, detail=str(e))


# ---- request bodies ---------------------------------------------------------
class ObservationIn(BaseModel):
    node_type: str
    attributes: dict = {}
    confidence: float = 0.6
    agent: str = "api"
    tool: str | None = None
    evidence: list[dict] | None = None
    label: str | None = None


class LinkIn(BaseModel):
    source: str | dict
    relation: str
    target: str | dict
    confidence: float = 0.6
    agent: str = "api"
    attributes: dict | None = None


class ScopeIn(BaseModel):
    pattern: str
    permission: str = "in"
    methods: list[str] = []
    rate_budget: int | None = None
    notes: str = ""


class IngestIn(BaseModel):
    tool: str
    text: str
    agent: str | None = None


class QueryIn(BaseModel):
    spec: dict
    limit: int = 200


class CheckIn(BaseModel):
    check: str
    status: str
    agent: str = "analyst"
    note: str = ""
    evidence: dict | None = None


class ReviewIn(BaseModel):
    verdict: str                 # confirm | reject | flag
    reviewer: str = "analyst"
    note: str = ""


class EditIn(BaseModel):
    attributes: dict
    reviewer: str = "analyst"


# ---- meta -------------------------------------------------------------------
@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "version": "0.1.0"}


@app.get("/api/schema")
def schema() -> dict:
    return {"node_types": node_types(), "relation_types": relation_types()}


@app.get("/api/skills")
def skills() -> list[dict]:
    return list_skills()


@app.get("/api/skills/{name}")
def skill(name: str) -> dict:
    try:
        return load_skill(name)
    except KeyError:
        raise HTTPException(status_code=404, detail=f"unknown skill {name!r}")


# ---- project reads ----------------------------------------------------------
@app.get("/api/{project}/stats")
def stats(project: str) -> dict:
    return store.stats(_ensure(project))


@app.get("/api/{project}/scope")
def get_scope(project: str) -> dict:
    return store.get_scope(_ensure(project))


@app.get("/api/{project}/assets")
def assets(project: str, q: str = "", type: str | None = None,
           scope_status: str | None = None, min_confidence: float = 0.0,
           limit: int = Query(100, le=1000)) -> list[dict]:
    return store.search(_ensure(project), q, node_type=type, scope_status=scope_status,
                        min_confidence=min_confidence, limit=limit)


@app.get("/api/{project}/assets/{asset_id}")
def asset(project: str, asset_id: str) -> dict:
    node = store.get_asset(_ensure(project), asset_id)
    if node is None:
        raise HTTPException(status_code=404, detail="asset not found")
    return node


@app.get("/api/{project}/assets/{asset_id}/neighbors")
def neighbors(project: str, asset_id: str, relation: str | None = None,
              direction: str = "both") -> dict:
    return store.neighbors(_ensure(project), asset_id, relation=relation, direction=direction)


@app.get("/api/{project}/assets/{asset_id}/evidence")
def evidence(project: str, asset_id: str) -> list[dict]:
    return store.get_evidence(_ensure(project), asset_id)


@app.get("/api/{project}/assets/{asset_id}/history")
def history(project: str, asset_id: str, limit: int = 100) -> list[dict]:
    return store.get_history(_ensure(project), asset_id, limit)


@app.get("/api/{project}/graph")
def graph(project: str, limit: int = Query(500, le=5000)) -> dict:
    """Nodes + edges for the explorer / flow map."""
    p = _ensure(project)
    nodes = store.search(p, "", limit=limit)
    ids = {n["id"] for n in nodes}
    edges: list[dict] = []
    seen: set[str] = set()
    for n in nodes:
        for e in store.neighbors(p, n["id"], limit=limit)["edges"]:
            if e["id"] in seen or e["source_id"] not in ids or e["target_id"] not in ids:
                continue
            seen.add(e["id"])
            edges.append(e)
    return {"nodes": nodes, "edges": edges}


@app.get("/api/{project}/gaps")
def gaps(project: str, scope_status: str = "in_scope") -> dict:
    return store.get_gaps(_ensure(project), scope_status)


@app.get("/api/{project}/changes")
def changes(project: str, since: str, limit: int = 200) -> dict:
    return _guard(store.get_changes, _ensure(project), since, limit)


@app.get("/api/{project}/duplicates")
def duplicates(project: str) -> list[dict]:
    return store.find_duplicates(_ensure(project))


@app.get("/api/{project}/audit")
def audit(project: str, limit: int = 100) -> list[dict]:
    return store.get_audit(_ensure(project), limit)


@app.get("/api/{project}/context")
def context(project: str, target: str, purpose: str = "authorized_security_research",
            depth: int = 1) -> dict:
    return _guard(ctx.build, _ensure(project), target, purpose=purpose, depth=depth)


# ---- expert reads -----------------------------------------------------------
@app.get("/api/{project}/priorities")
def priorities(project: str, limit: int = 25, scope_status: str | None = "in_scope") -> list[dict]:
    return store.get_priorities(_ensure(project), limit, scope_status)


@app.get("/api/{project}/findings")
def findings(project: str) -> list[dict]:
    rows = store.search(_ensure(project), "", node_type="finding", limit=1000)
    return sorted(rows, key=lambda n: {"critical": 0, "high": 1, "medium": 2, "low": 3}
                  .get((n["attributes"] or {}).get("severity", "info"), 4))


@app.get("/api/{project}/assets/{asset_id}/playbook")
def playbook(project: str, asset_id: str) -> dict:
    return _guard(store.get_playbook, _ensure(project), asset_id)


@app.get("/api/{project}/path")
def path(project: str, source: str, target: str, max_depth: int = 6) -> dict:
    return find_path(_ensure(project), source, target, max_depth)


@app.get("/api/{project}/export")
def export(project: str, fmt: str = "json") -> PlainTextResponse:
    content, media = _guard(export_graph, _ensure(project), fmt)
    return PlainTextResponse(content, media_type=media)


@app.get("/api/{project}/events")
def events(project: str, limit: int = 50) -> list[dict]:
    _ensure(project)
    return bus.history(project, limit)


@app.get("/api/ingest/tools")
def ingest_tools() -> dict:
    return {"tools": INGEST_TOOLS}


# ---- coverage / completeness (anti-hallucination) ---------------------------
@app.get("/api/{project}/coverage")
def coverage_summary(project: str, scope_status: str | None = "in_scope") -> dict:
    return store.coverage_summary(_ensure(project), scope_status)


@app.get("/api/{project}/assets/{asset_id}/coverage")
def asset_coverage(project: str, asset_id: str) -> dict:
    return _guard(store.get_coverage, _ensure(project), asset_id)


@app.get("/api/{project}/worklist")
def worklist(project: str, limit: int = 100, scope_status: str | None = "in_scope") -> list[dict]:
    return store.get_worklist(_ensure(project), limit, scope_status)


@app.get("/api/checks")
def checks() -> dict:
    from recongraph.core.checks import catalog
    return catalog()


@app.post("/api/{project}/query", dependencies=[Depends(require_write)])
def query(project: str, body: QueryIn) -> list[dict]:
    return structured_query(_ensure(project), body.spec, body.limit)


# ---- realtime ---------------------------------------------------------------
@app.websocket("/ws/{project}")
async def ws(websocket: WebSocket, project: str):
    await websocket.accept()
    _ensure(project)
    for evt in bus.history(project, 20):           # backfill recent
        await websocket.send_json(evt)
    q, handle = bus.subscribe(project)
    try:
        while True:
            await websocket.send_json(await q.get())
    except WebSocketDisconnect:
        pass
    finally:
        bus.unsubscribe(project, handle)


# ---- writes (gated) ---------------------------------------------------------
@app.post("/api/{project}/observations", dependencies=[Depends(require_write)])
def submit(project: str, obs: ObservationIn) -> dict:
    return _guard(store.submit_observation, _ensure(project), obs.node_type, obs.attributes,
                  confidence=obs.confidence, agent=obs.agent, tool=obs.tool,
                  evidence=obs.evidence, label=obs.label)


@app.post("/api/{project}/links", dependencies=[Depends(require_write)])
def link(project: str, body: LinkIn) -> dict:
    return _guard(store.link, _ensure(project), body.source, body.relation, body.target,
                  confidence=body.confidence, agent=body.agent, attributes=body.attributes)


@app.post("/api/{project}/scope", dependencies=[Depends(require_write)])
def add_scope(project: str, body: ScopeIn) -> dict:
    return _guard(store.add_scope, _ensure(project), body.pattern, body.permission,
                  methods=body.methods, rate_budget=body.rate_budget, notes=body.notes)


@app.post("/api/{project}/ingest", dependencies=[Depends(require_write)])
def ingest_endpoint(project: str, body: IngestIn) -> dict:
    return _guard(ingest_tool, store, _ensure(project), body.tool, body.text, body.agent)


@app.post("/api/{project}/assets/{asset_id}/checks", dependencies=[Depends(require_write)])
def record_check(project: str, asset_id: str, body: CheckIn) -> dict:
    return _guard(store.record_check, _ensure(project), asset_id, body.check, body.status,
                  agent=body.agent, note=body.note, evidence=body.evidence)


@app.post("/api/{project}/assets/{asset_id}/review", dependencies=[Depends(require_write)])
def review_asset(project: str, asset_id: str, body: ReviewIn) -> dict:
    return _guard(store.review, _ensure(project), asset_id, body.verdict,
                  reviewer=body.reviewer, note=body.note)


@app.patch("/api/{project}/assets/{asset_id}", dependencies=[Depends(require_write)])
def edit_asset(project: str, asset_id: str, body: EditIn) -> dict:
    return _guard(store.edit_asset, _ensure(project), asset_id, body.attributes,
                  reviewer=body.reviewer)


# ---- dashboard --------------------------------------------------------------
if WEB_DIR.exists():
    app.mount("/assets", StaticFiles(directory=WEB_DIR / "assets"), name="assets") \
        if (WEB_DIR / "assets").exists() else None

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(WEB_DIR / "index.html")


def main() -> None:  # pragma: no cover
    import uvicorn
    uvicorn.run("recongraph.api.app:app", host=settings.api_host, port=settings.api_port)


if __name__ == "__main__":  # pragma: no cover
    main()
