"""A minimal 'agent' showing the Understand -> Contribute -> Coordinate loop.

    python examples/agent_quickstart.py
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from recongraph import ReconGraphClient  # noqa: E402
from recongraph.core.schema import Confidence, RelationType  # noqa: E402


async def main() -> None:
    graph = ReconGraphClient(project="quickstart", agent="js-agent")
    await graph.ensure()
    await graph.add_scope("*.example.com", "in", methods=["http-get"], rate_budget=60)

    # UNDERSTAND — what's authorized, and what do we already know?
    scope = await graph.get_scope()
    print("authorized:", [r["pattern"] for r in scope["rules"] if r["permission"] == "in"])

    # CONTRIBUTE — submit every discovery as you make it (see always-update-graph skill)
    host = await graph.discover("subdomain", {"host": "api.example.com"},
                                confidence=Confidence.CORROBORATED, tool="subfinder")
    js = await graph.discover("jsfile", {"url": "https://api.example.com/app.js"}, tool="katana")
    ep = await graph.discover(
        "endpoint", {"host": "api.example.com", "method": "GET", "path": "/api/v2/users"},
        tool="katana",
        evidence=[{"kind": "js_match", "uri": js["attributes"]["url"], "content": "fetch('/api/v2/users')"}],
    )
    await graph.link(js["id"], RelationType.REFERENCES.value, ep["id"])
    await graph.link(ep["id"], RelationType.DISCOVERED_FROM.value, js["id"])
    print("discovered endpoint:", ep["key"], "scope:", ep["scope_status"])

    # COORDINATE — hand the next agent a focused package, and surface what's unknown
    ctx = await graph.get_context("subdomain:api.example.com", purpose="api_authz_review")
    print("context assets:", [a["key"] for a in ctx["relevant_assets"]])
    gaps = await graph.get_gaps()
    print("open gaps:", {k: len(v) for k, v in gaps.items() if v})


if __name__ == "__main__":
    asyncio.run(main())
