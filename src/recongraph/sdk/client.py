"""ReconGraphClient — the standardized agent/developer interface.

Every agent gets the SAME client regardless of its underlying AI provider. Methods
are async (recon agents are I/O bound and usually async); the in-process engine runs
in a worker thread so it never blocks the event loop.

    from recongraph import ReconGraphClient
    graph = ReconGraphClient(project="acme-bbp")
    await graph.ensure()
    await graph.discover("subdomain", {"host": "api.example.com"}, agent="recon")
    ctx = await graph.get_context("subdomain:api.example.com", purpose="api_authz_review")
"""
from __future__ import annotations

import asyncio
from typing import Any

from recongraph.context.builder import ContextBuilder
from recongraph.core.graph import GraphStore
from recongraph.core.schema import Confidence


class ReconGraphClient:
    def __init__(self, project: str, *, database_url: str | None = None, agent: str = "unknown"):
        self.project = project
        self.default_agent = agent
        self._store = GraphStore(database_url)
        self._ctx = ContextBuilder(self._store)

    async def _run(self, fn, *args, **kwargs) -> Any:
        return await asyncio.to_thread(fn, *args, **kwargs)

    async def ensure(self) -> str:
        """Create the project if needed."""
        return await self._run(self._store.ensure_project, self.project)

    # ---- authorization (operator) ------------------------------------------
    async def add_scope(self, pattern: str, permission: str = "in", **kw) -> dict:
        return await self._run(self._store.add_scope, self.project, pattern, permission, **kw)

    async def get_scope(self) -> dict:
        return await self._run(self._store.get_scope, self.project)

    # ---- contribute ---------------------------------------------------------
    async def discover(
        self, node_type: str, attributes: dict, *, confidence: float = Confidence.REPORTED,
        agent: str | None = None, tool: str | None = None, evidence: list[dict] | None = None,
        label: str | None = None,
    ) -> dict:
        return await self._run(
            self._store.submit_observation, self.project, node_type, attributes,
            confidence=confidence, agent=agent or self.default_agent, tool=tool,
            evidence=evidence, label=label,
        )

    async def link(
        self, source: dict | str, relation: str, target: dict | str, *,
        confidence: float = Confidence.REPORTED, agent: str | None = None,
        attributes: dict | None = None,
    ) -> dict:
        return await self._run(
            self._store.link, self.project, source, relation, target,
            confidence=confidence, agent=agent or self.default_agent, attributes=attributes,
        )

    async def link_evidence(self, node_id: str, evidence: dict, agent: str | None = None) -> dict:
        return await self._run(
            self._store.link_evidence, self.project, node_id, evidence,
            agent or self.default_agent,
        )

    # ---- understand ---------------------------------------------------------
    async def get_asset(self, asset_id: str) -> dict | None:
        return await self._run(self._store.get_asset, self.project, asset_id)

    async def search(self, query: str = "", **kw) -> list[dict]:
        return await self._run(self._store.search, self.project, query, **kw)

    async def neighbors(self, asset_id: str, **kw) -> dict:
        return await self._run(self._store.neighbors, self.project, asset_id, **kw)

    async def get_evidence(self, node_id: str) -> list[dict]:
        return await self._run(self._store.get_evidence, self.project, node_id)

    async def get_history(self, asset_id: str, limit: int = 100) -> list[dict]:
        return await self._run(self._store.get_history, self.project, asset_id, limit)

    async def get_changes(self, since: str, limit: int = 200) -> dict:
        return await self._run(self._store.get_changes, self.project, since, limit)

    async def get_gaps(self, scope_status: str = "in_scope") -> dict:
        return await self._run(self._store.get_gaps, self.project, scope_status)

    async def find_duplicates(self) -> list[dict]:
        return await self._run(self._store.find_duplicates, self.project)

    # ---- coordinate ---------------------------------------------------------
    async def get_context(
        self, target: str, *, purpose: str = "authorized_security_research",
        depth: int = 1, max_assets: int = 40,
    ) -> dict:
        return await self._run(
            self._ctx.build, self.project, target,
            purpose=purpose, depth=depth, max_assets=max_assets,
        )

    async def stats(self) -> dict:
        return await self._run(self._store.stats, self.project)

    # ---- expert: priorities, playbook, path, query, export, ingest ----------
    async def get_priorities(self, limit: int = 25, scope_status: str | None = "in_scope") -> list[dict]:
        return await self._run(self._store.get_priorities, self.project, limit, scope_status)

    async def get_playbook(self, asset_id: str) -> dict:
        return await self._run(self._store.get_playbook, self.project, asset_id)

    async def find_path(self, source_id: str, target_id: str, max_depth: int = 6) -> dict:
        from recongraph.core.query import find_path
        return await self._run(find_path, self.project, source_id, target_id, max_depth)

    async def query(self, spec: dict, limit: int = 200) -> list[dict]:
        from recongraph.core.query import structured_query
        return await self._run(structured_query, self.project, spec, limit)

    async def export(self, fmt: str = "json") -> tuple[str, str]:
        from recongraph.core.query import export_graph
        return await self._run(export_graph, self.project, fmt)

    async def ingest(self, tool: str, text: str, agent: str | None = None) -> dict:
        from recongraph.ingest import ingest as _ingest
        return await self._run(_ingest, self._store, self.project, tool, text, agent or self.default_agent)

    # ---- coverage / completeness -------------------------------------------
    async def get_coverage(self, asset_id: str) -> dict:
        return await self._run(self._store.get_coverage, self.project, asset_id)

    async def record_check(self, asset_id: str, check: str, status: str, *,
                           note: str = "", agent: str | None = None,
                           evidence: dict | None = None) -> dict:
        return await self._run(self._store.record_check, self.project, asset_id, check, status,
                               agent=agent or self.default_agent, note=note, evidence=evidence)

    async def get_worklist(self, limit: int = 100, scope_status: str | None = "in_scope") -> list[dict]:
        return await self._run(self._store.get_worklist, self.project, limit, scope_status)

    async def coverage_summary(self, scope_status: str | None = "in_scope") -> dict:
        return await self._run(self._store.coverage_summary, self.project, scope_status)

    # ---- human curation -----------------------------------------------------
    async def review(self, asset_id: str, verdict: str, *, reviewer: str = "analyst",
                     note: str = "") -> dict:
        return await self._run(self._store.review, self.project, asset_id, verdict,
                               reviewer=reviewer, note=note)

    async def edit_asset(self, asset_id: str, attributes: dict, *, reviewer: str = "analyst") -> dict:
        return await self._run(self._store.edit_asset, self.project, asset_id, attributes,
                               reviewer=reviewer)

    def subscribe(self):
        """Subscribe to this project's realtime events. Yields event dicts.

            async for evt in graph.subscribe():
                ...
        """
        from recongraph.core.events import bus

        async def _gen():
            q, handle = bus.subscribe(self.project)
            try:
                while True:
                    yield await q.get()
            finally:
                bus.unsubscribe(self.project, handle)
        return _gen()

    async def audit(self, limit: int = 100) -> list[dict]:
        return await self._run(self._store.get_audit, self.project, limit)
