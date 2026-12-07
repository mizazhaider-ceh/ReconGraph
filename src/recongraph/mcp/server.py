"""ReconGraph MCP server — exposes the graph.* tools to any compatible AI client.

Run:  recongraph mcp            (or)   python -m recongraph.mcp.server
Env:  RECONGRAPH_PROJECT (default "default"), RECONGRAPH_DATABASE_URL

Tools (the agent-facing contract):
  graph.get_scope          graph.search           graph.get_asset
  graph.neighbors          graph.submit_observation
  graph.link               graph.link_evidence    graph.get_evidence
  graph.get_context        graph.get_changes      graph.get_history
  graph.get_gaps           graph.find_duplicates  graph.stats

Design note: agents SUBMIT observations; they cannot mutate scope or overwrite
trusted records. Every call is validated, deduped, provenance-stamped and audited.
"""
from __future__ import annotations

import os

from recongraph.context.builder import ContextBuilder
from recongraph.core.graph import GraphError, GraphStore
from recongraph.core.schema import node_types, relation_types


def build_server():  # pragma: no cover - thin MCP wiring
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as e:
        raise SystemExit(
            "The MCP server needs the 'mcp' package. Install with: pip install 'recongraph[mcp]'"
        ) from e

    project = os.environ.get("RECONGRAPH_PROJECT", "default")
    store = GraphStore()
    store.ensure_project(project)
    ctx = ContextBuilder(store)

    mcp = FastMCP("ReconGraph")

    def _safe(fn, *a, **k):
        try:
            return {"ok": True, "result": fn(*a, **k)}
        except GraphError as e:
            return {"ok": False, "error": str(e)}

    @mcp.tool(name="graph.get_scope")
    def get_scope() -> dict:
        """Retrieve authorization boundaries BEFORE proposing any action."""
        return _safe(store.get_scope, project)

    @mcp.tool(name="graph.search")
    def search(query: str = "", node_type: str = "", scope_status: str = "",
               min_confidence: float = 0.0, limit: int = 50) -> dict:
        """Search target intelligence. node_type one of: """ + ", ".join(node_types())
        return _safe(store.search, project, query, node_type=node_type or None,
                     scope_status=scope_status or None, min_confidence=min_confidence, limit=limit)

    @mcp.tool(name="graph.get_asset")
    def get_asset(asset_id: str) -> dict:
        """Retrieve one asset (by id or 'type:key') with its metadata."""
        return _safe(store.get_asset, project, asset_id)

    @mcp.tool(name="graph.neighbors")
    def neighbors(asset_id: str, relation: str = "", direction: str = "both",
                  limit: int = 100) -> dict:
        """Explore connected assets. direction: both|in|out."""
        return _safe(store.neighbors, project, asset_id, relation=relation or None,
                     direction=direction, limit=limit)

    @mcp.tool(name="graph.submit_observation")
    def submit_observation(node_type: str, attributes: dict, confidence: float = 0.6,
                           agent: str = "mcp-agent", tool: str = "",
                           evidence: list[dict] | None = None, label: str = "") -> dict:
        """Submit a discovery. ALWAYS call this whenever you find or classify an asset.
        node_type one of: """ + ", ".join(node_types())
        return _safe(store.submit_observation, project, node_type, attributes,
                     confidence=confidence, agent=agent, tool=tool or None,
                     evidence=evidence, label=label or None)

    @mcp.tool(name="graph.link")
    def link(source: str, relation: str, target: str, confidence: float = 0.6,
             agent: str = "mcp-agent") -> dict:
        """Create a relationship between two node ids. relation one of: """ \
            + ", ".join(relation_types())
        return _safe(store.link, project, source, relation, target,
                     confidence=confidence, agent=agent)

    @mcp.tool(name="graph.link_evidence")
    def link_evidence(node_id: str, evidence: dict, agent: str = "mcp-agent") -> dict:
        """Attach supporting evidence to a node (raises its confidence)."""
        return _safe(store.link_evidence, project, node_id, evidence, agent)

    @mcp.tool(name="graph.get_evidence")
    def get_evidence(node_id: str) -> dict:
        """List evidence supporting a node."""
        return _safe(store.get_evidence, project, node_id)

    @mcp.tool(name="graph.get_context")
    def get_context(target: str, purpose: str = "authorized_security_research",
                    depth: int = 1, max_assets: int = 40) -> dict:
        """Build a focused, task-specific intelligence package for an agent.
        Use this FIRST before investigating a target — it is far cheaper than the full graph."""
        return _safe(ctx.build, project, target, purpose=purpose, depth=depth, max_assets=max_assets)

    @mcp.tool(name="graph.get_changes")
    def get_changes(since: str, limit: int = 200) -> dict:
        """Retrieve new/updated assets since an ISO timestamp."""
        return _safe(store.get_changes, project, since, limit)

    @mcp.tool(name="graph.get_history")
    def get_history(asset_id: str, limit: int = 100) -> dict:
        """Retrieve the observation history for an asset."""
        return _safe(store.get_history, project, asset_id, limit)

    @mcp.tool(name="graph.get_gaps")
    def get_gaps(scope_status: str = "in_scope") -> dict:
        """Identify missing intelligence and unanswered questions."""
        return _safe(store.get_gaps, project, scope_status)

    @mcp.tool(name="graph.find_duplicates")
    def find_duplicates() -> dict:
        """Identify potential duplicate observations across node types."""
        return _safe(store.find_duplicates, project)

    @mcp.tool(name="graph.stats")
    def stats() -> dict:
        """Summary counts for the project graph."""
        return _safe(store.stats, project)

    @mcp.tool(name="graph.priorities")
    def priorities(limit: int = 25, scope_status: str = "in_scope") -> dict:
        """Rank in-scope assets by attack-surface interest (where to look first)."""
        return _safe(store.get_priorities, project, limit, scope_status or None)

    @mcp.tool(name="graph.playbook")
    def playbook(asset_id: str) -> dict:
        """Suggested next AUTHORIZED checks for an asset (methodology, not a claim of a bug)."""
        return _safe(store.get_playbook, project, asset_id)

    @mcp.tool(name="graph.path")
    def path(source: str, target: str, max_depth: int = 6) -> dict:
        """Shortest relationship chain between two assets."""
        from recongraph.core.query import find_path
        return _safe(find_path, project, source, target, max_depth)

    @mcp.tool(name="graph.query")
    def query(spec: dict, limit: int = 200) -> dict:
        """Structured query. spec keys: type, scope_status, min_confidence, key_contains,
        has_param_named, tag. Results are signal-scored and ranked."""
        from recongraph.core.query import structured_query
        return _safe(structured_query, project, spec, limit)

    @mcp.tool(name="graph.ingest")
    def ingest(tool: str, text: str, agent: str = "mcp-ingest") -> dict:
        """Ingest recon tool output (subfinder|dnsx|httpx|katana|urls|nuclei|hosts)."""
        from recongraph.ingest import ingest as _ingest
        return _safe(_ingest, store, project, tool, text, agent)

    @mcp.tool(name="graph.export")
    def export(fmt: str = "json") -> dict:
        """Export the graph (json|graphml|csv)."""
        from recongraph.core.query import export_graph
        try:
            content, media = export_graph(project, fmt)
            return {"ok": True, "result": {"format": fmt, "media_type": media, "content": content}}
        except Exception as e:
            return {"ok": False, "error": str(e)}

    @mcp.tool(name="graph.recent_events")
    def recent_events(limit: int = 50) -> dict:
        """Recent graph changes (realtime feed backfill) — what other agents just did."""
        from recongraph.core.events import bus
        return {"ok": True, "result": bus.history(project, limit)}

    @mcp.tool(name="graph.get_coverage")
    def get_coverage(asset_id: str) -> dict:
        """The testing checklist for an asset: every required check + its status.
        Read this BEFORE testing so you do not skip checks or repeat done ones."""
        return _safe(store.get_coverage, project, asset_id)

    @mcp.tool(name="graph.record_check")
    def record_check(asset_id: str, check: str, status: str, note: str = "",
                     agent: str = "mcp-agent", evidence: dict | None = None) -> dict:
        """Record the result of a check. status: pending|tested|vulnerable|not_applicable|skipped.
        A 'tested'/'vulnerable' result MUST include a note or evidence to count as grounded —
        never claim a check you cannot show."""
        return _safe(store.record_check, project, asset_id, check, status,
                     agent=agent, note=note, evidence=evidence)

    @mcp.tool(name="graph.get_worklist")
    def get_worklist(limit: int = 100) -> dict:
        """Everything still untested, ranked by priority. If it is here, you have NOT
        covered it yet. Work this list to completion — do not stop at 'some' checks."""
        return _safe(store.get_worklist, project, limit)

    @mcp.tool(name="graph.coverage_summary")
    def coverage_summary() -> dict:
        """Overall testing completeness for the project and the least-covered assets."""
        return _safe(store.coverage_summary, project)

    @mcp.tool(name="graph.review")
    def review(asset_id: str, verdict: str, reviewer: str = "analyst", note: str = "") -> dict:
        """Human/senior review of an observation. verdict: confirm|reject|flag.
        reject marks a false positive and removes it from priorities."""
        return _safe(store.review, project, asset_id, verdict, reviewer=reviewer, note=note)

    return mcp


def main() -> None:  # pragma: no cover
    build_server().run()


if __name__ == "__main__":  # pragma: no cover
    main()
