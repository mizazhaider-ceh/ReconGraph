"""Tests for the expert layer: ingestion, signals/priorities, path, query, export, events."""
from __future__ import annotations

import asyncio
import json

import pytest

from recongraph.core.graph import GraphStore
from recongraph.core.query import export_graph, find_path, structured_query
from recongraph.core.schema import RelationType
from recongraph.core.signals import playbook_for, score_node
from recongraph.ingest import ingest


@pytest.fixture()
def store(tmp_path):
    g = GraphStore(f"sqlite:///{tmp_path}/e.db")
    g.ensure_project("e")
    g.add_scope("e", "*.example.com", "in")
    return g


def test_ingest_subfinder_plaintext_and_json(store):
    txt = "api.example.com\nwww.example.com\n" + json.dumps({"host": "dev.example.com"})
    c = ingest(store, "e", "subfinder", txt)
    assert c["nodes"] == 3
    assert store.stats("e")["nodes_by_type"]["subdomain"] == 3


def test_ingest_httpx_creates_app_and_tech(store):
    line = json.dumps({"url": "https://api.example.com", "tech": ["nginx", "Express"],
                       "webserver": "nginx"})
    c = ingest(store, "e", "httpx", line)
    types = store.stats("e")["nodes_by_type"]
    assert types.get("webapp") == 1 and types.get("technology", 0) >= 2
    assert c["edges"] >= 2


def test_ingest_katana_splits_js_from_endpoints(store):
    txt = "https://api.example.com/api/v2/users\nhttps://cdn.example.com/app.js"
    ingest(store, "e", "katana", txt)
    types = store.stats("e")["nodes_by_type"]
    assert types.get("endpoint") == 1 and types.get("jsfile") == 1


def test_ingest_nuclei_creates_finding_with_evidence(store):
    line = json.dumps({"template-id": "tech-detect", "info": {"name": "Exposed .git",
                       "severity": "high"}, "matched-at": "https://api.example.com/.git/"})
    c = ingest(store, "e", "nuclei", line)
    assert c["findings"] == 1
    f = store.search("e", "", node_type="finding")
    assert f and store.get_evidence("e", f[0]["id"])


def test_signal_scoring_prioritizes_auth_and_idor(store):
    auth = score_node({"type": "endpoint", "key": "post api.example.com/api/v2/auth/login",
                       "attributes": {"method": "POST"}, "scope_status": "in_scope"})
    plain = score_node({"type": "endpoint", "key": "get api.example.com/static/logo",
                        "attributes": {"method": "GET"}, "scope_status": "in_scope"})
    assert auth["score"] > plain["score"]
    assert "auth-surface" in auth["tags"] and "state-changing" in auth["tags"]
    param = score_node({"type": "parameter", "key": "ep#query:redirect_uri",
                        "attributes": {"name": "redirect_uri"}, "scope_status": "in_scope"})
    assert "ssrf" in param["tags"] or "open-redirect" in param["tags"]
    assert playbook_for(auth["tags"])


def test_out_of_scope_is_deprioritized(store):
    store.add_scope("e", "secret.example.com", "out")
    hot = {"type": "endpoint", "key": "get secret.example.com/admin/login",
           "attributes": {"method": "GET"}, "scope_status": "out_of_scope"}
    assert score_node(hot)["score"] < 20


def test_priorities_endpoint_ranks(store):
    store.submit_observation("e", "endpoint",
                             {"host": "api.example.com", "method": "POST", "path": "/auth/login"})
    store.submit_observation("e", "endpoint",
                             {"host": "api.example.com", "method": "GET", "path": "/img/x"})
    pr = store.get_priorities("e", limit=10)
    assert pr and "auth" in pr[0]["key"]


def test_find_path_between_assets(store):
    js = store.submit_observation("e", "jsfile", {"url": "https://cdn.example.com/a.js"})
    ep = store.submit_observation("e", "endpoint",
                                  {"host": "api.example.com", "method": "GET", "path": "/u"})
    store.link("e", js["id"], RelationType.REFERENCES.value, ep["id"])
    p = find_path("e", js["id"], ep["id"])
    assert p["found"] and p["hops"] == 1
    assert find_path("e", js["id"], "nonexistent")["found"] is False


def test_structured_query_filters_and_scores(store):
    store.submit_observation("e", "endpoint",
                             {"host": "api.example.com", "method": "GET", "path": "/admin/panel"})
    res = structured_query("e", {"type": "endpoint", "key_contains": "admin"})
    assert res and res[0]["signal"]["score"] > 0
    assert all(r["type"] == "endpoint" for r in res)


def test_export_formats(store):
    store.submit_observation("e", "subdomain", {"host": "a.example.com"})
    j, m = export_graph("e", "json")
    assert m == "application/json" and "nodes" in json.loads(j)
    g, gm = export_graph("e", "graphml")
    assert "<graphml" in g and gm == "application/xml"
    c, cm = export_graph("e", "csv")
    assert cm == "text/csv" and "type" in c.splitlines()[0]


def test_events_published_on_write(store):
    from recongraph.core.events import bus
    got = {}

    async def run():
        q, handle = bus.subscribe("e")
        await asyncio.to_thread(store.submit_observation, "e", "ip", {"ip": "5.5.5.5"})
        evt = await asyncio.wait_for(q.get(), timeout=2)
        got.update(evt)
        bus.unsubscribe("e", handle)

    asyncio.run(run())
    assert got["event"] in ("node.created", "node.updated") and got["type"] == "ip"
