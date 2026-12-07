"""Core guarantees: identity/dedup, scope guard, confidence, context, gaps, evidence."""
from __future__ import annotations

import uuid

import pytest

from recongraph.core.graph import GraphError, GraphStore
from recongraph.core.schema import Confidence, RelationType, ScopeStatus


@pytest.fixture()
def store(tmp_path):
    url = f"sqlite:///{tmp_path}/t.db"
    g = GraphStore(url)
    g.ensure_project("t")
    return g


def test_identity_dedup_merges_same_asset(store):
    a = store.submit_observation("t", "subdomain", {"host": "API.Example.com."}, agent="r1")
    b = store.submit_observation("t", "subdomain", {"host": "api.example.com"}, agent="r2")
    assert a["id"] == b["id"]                 # normalized to the same node
    assert b["created"] is False
    assert b["observation_count"] == 2
    assert store.stats("t")["nodes_by_type"]["subdomain"] == 1


def test_confidence_reinforces_but_stays_bounded(store):
    a = store.submit_observation("t", "ip", {"ip": "1.1.1.1"}, confidence=0.6)
    b = store.submit_observation("t", "ip", {"ip": "1.1.1.1"}, confidence=0.6)
    assert b["confidence"] > a["confidence"]  # noisy-OR reinforcement
    assert b["confidence"] <= 1.0


def test_scope_guard_labels_but_agents_cannot_expand(store):
    store.add_scope("t", "*.example.com", "in")
    store.add_scope("t", "secret.example.com", "out")
    in_s = store.submit_observation("t", "subdomain", {"host": "api.example.com"})
    out_s = store.submit_observation("t", "subdomain", {"host": "secret.example.com"})
    unk = store.submit_observation("t", "subdomain", {"host": "elsewhere.org"})
    assert in_s["scope_status"] == ScopeStatus.IN_SCOPE.value
    assert out_s["scope_status"] == ScopeStatus.OUT_OF_SCOPE.value   # explicit out wins
    assert unk["scope_status"] == ScopeStatus.UNKNOWN.value          # discovery != authorization


def test_invalid_type_and_missing_identity_are_rejected(store):
    with pytest.raises(GraphError):
        store.submit_observation("t", "not_a_type", {"host": "x"})
    with pytest.raises(GraphError):
        store.submit_observation("t", "subdomain", {})   # no host


def test_link_dedups_and_reinforces(store):
    s = store.submit_observation("t", "subdomain", {"host": "a.example.com"})
    ip = store.submit_observation("t", "ip", {"ip": "2.2.2.2"})
    e1 = store.link("t", s["id"], RelationType.RESOLVES_TO.value, ip["id"])
    e2 = store.link("t", s["id"], RelationType.RESOLVES_TO.value, ip["id"])
    assert e1["id"] == e2["id"]
    assert e2["created"] is False
    assert store.stats("t")["edges"] == 1


def test_evidence_links_and_raises_confidence(store):
    n = store.submit_observation("t", "webapp", {"base_url": "https://a.example.com"}, confidence=0.6)
    before = store.get_asset("t", n["id"])["confidence"]
    store.link_evidence("t", n["id"], {"kind": "http_response", "content": "200 OK"}, agent="sec")
    after = store.get_asset("t", n["id"])
    assert after["confidence"] > before
    ev = store.get_evidence("t", n["id"])
    assert len(ev) == 1 and ev[0]["sha256"]          # content got hashed


def test_neighbors_and_history(store):
    s = store.submit_observation("t", "subdomain", {"host": "a.example.com"}, agent="recon", tool="subfinder")
    ip = store.submit_observation("t", "ip", {"ip": "3.3.3.3"})
    store.link("t", s["id"], RelationType.RESOLVES_TO.value, ip["id"])
    neigh = store.neighbors("t", s["id"])
    assert any(e["relation"] == RelationType.RESOLVES_TO.value for e in neigh["edges"])
    hist = store.get_history("t", s["id"])
    assert hist and hist[0]["agent"] == "recon" and hist[0]["tool"] == "subfinder"


def test_gaps_detects_missing_intelligence(store):
    store.add_scope("t", "*.example.com", "in")
    store.submit_observation("t", "subdomain", {"host": "lonely.example.com"})  # no RESOLVES_TO
    store.submit_observation("t", "endpoint",
                             {"host": "example.com", "method": "GET", "path": "/x"})  # no evidence
    gaps = store.get_gaps("t", scope_status=None)
    assert "lonely.example.com" in gaps["unresolved_subdomains"]
    assert any("/x" in e for e in gaps["endpoints_without_evidence"])


def test_context_builder_packages_relevant_subgraph(store):
    store.add_scope("t", "*.example.com", "in")
    app = store.submit_observation("t", "webapp", {"base_url": "https://api.example.com"})
    tech = store.submit_observation("t", "technology", {"name": "nginx", "version": "1.25"})
    store.link("t", app["id"], RelationType.USES_TECHNOLOGY.value, tech["id"])
    ep = store.submit_observation("t", "endpoint",
                                  {"host": "api.example.com", "method": "GET", "path": "/u"})
    store.link("t", app["id"], RelationType.CONTAINS_ENDPOINT.value, ep["id"])

    from recongraph.context.builder import ContextBuilder
    ctx = ContextBuilder(store).build("t", app["id"], purpose="api_authz_review", depth=2)
    keys = {a["key"] for a in ctx["relevant_assets"]}
    assert any("/u" in k for k in keys)                       # pulled the endpoint in
    assert ctx["known_technologies"] and ctx["known_technologies"][0]["name"].startswith("nginx")
    assert ctx["restrictions"]["scope"]                       # scope carried into the package


def test_project_isolation(store):
    store.ensure_project("other")
    store.submit_observation("t", "ip", {"ip": "9.9.9.9"})
    assert store.stats("t")["nodes_total"] == 1
    assert store.stats("other")["nodes_total"] == 0


@pytest.mark.asyncio
async def test_async_sdk_client(tmp_path):
    from recongraph.sdk.client import ReconGraphClient
    c = ReconGraphClient(f"p{uuid.uuid4().hex[:6]}", database_url=f"sqlite:///{tmp_path}/s.db", agent="sdk")
    await c.ensure()
    await c.add_scope("*.example.com", "in")
    n = await c.discover("subdomain", {"host": "api.example.com"})
    assert n["scope_status"] == ScopeStatus.IN_SCOPE.value
    ctx = await c.get_context("subdomain:api.example.com")
    assert ctx["task"]["purpose"]
