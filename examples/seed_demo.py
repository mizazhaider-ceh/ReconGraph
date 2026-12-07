"""Seed a realistic demo project so the dashboard and tools have data to show.

    python examples/seed_demo.py          # project "demo"

Simulates five agents contributing to one shared graph on an AUTHORIZED target,
exactly as the multi-agent workflow would: recon -> js -> api -> tech -> security.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from recongraph.core.graph import GraphStore  # noqa: E402
from recongraph.core.schema import Confidence, RelationType  # noqa: E402

PROJECT = sys.argv[1] if len(sys.argv) > 1 else "demo"


def main() -> None:
    g = GraphStore()
    g.ensure_project(PROJECT)

    # --- operator defines authorized scope (agents can never do this) ---------
    g.add_scope(PROJECT, "*.example.com", "in",
                methods=["passive", "http-get", "safe-fuzz"], rate_budget=60,
                notes="Authorized bug bounty target")
    g.add_scope(PROJECT, "admin.example.com", "out", notes="Explicitly excluded by program")

    # --- Recon Agent ----------------------------------------------------------
    dom = g.submit_observation(PROJECT, "domain", {"host": "example.com"},
                               confidence=Confidence.CONFIRMED, agent="recon", tool="subfinder")
    for host in ["api.example.com", "www.example.com", "cdn.example.com", "admin.example.com"]:
        sd = g.submit_observation(PROJECT, "subdomain", {"host": host},
                                  confidence=Confidence.REPORTED, agent="recon", tool="subfinder")
        g.link(PROJECT, sd["id"], RelationType.BELONGS_TO.value, dom["id"], agent="recon")

    ip = g.submit_observation(PROJECT, "ip", {"ip": "93.184.216.34"},
                              confidence=Confidence.CORROBORATED, agent="recon", tool="dnsx")
    api_sd = g.get_asset(PROJECT, "subdomain:api.example.com")
    g.link(PROJECT, api_sd["id"], RelationType.RESOLVES_TO.value, ip["id"],
           confidence=Confidence.CORROBORATED, agent="recon",
           )

    svc = g.submit_observation(PROJECT, "service", {"host": "api.example.com", "port": 443, "proto": "tcp"},
                               confidence=Confidence.REPORTED, agent="recon", tool="nmap")
    app = g.submit_observation(PROJECT, "webapp", {"base_url": "https://api.example.com"},
                               confidence=Confidence.REPORTED, agent="recon", tool="httpx",
                               evidence=[{"kind": "http_response", "uri": "https://api.example.com/",
                                          "content": "HTTP/1.1 200 OK\nServer: nginx"}])
    g.link(PROJECT, svc["id"], RelationType.HOSTS.value, app["id"], agent="recon")

    # --- Technology Agent -----------------------------------------------------
    for name, ver in [("nginx", "1.25.3"), ("express", "4.19"), ("postgresql", "")]:
        t = g.submit_observation(PROJECT, "technology", {"name": name, "version": ver},
                                 confidence=Confidence.REPORTED, agent="tech", tool="wappalyzer")
        g.link(PROJECT, app["id"], RelationType.USES_TECHNOLOGY.value, t["id"], agent="tech")

    # --- JavaScript Agent: finds a bundle and extracts routes -----------------
    js = g.submit_observation(PROJECT, "jsfile", {"url": "https://cdn.example.com/static/app.9f2.js"},
                              confidence=Confidence.CORROBORATED, agent="js", tool="katana")
    api_node = g.submit_observation(PROJECT, "api", {"host": "api.example.com", "path": "/api/v2"},
                                    confidence=Confidence.REPORTED, agent="js")
    for method, path, params in [
        ("GET", "/api/v2/users", ["id", "include"]),
        ("POST", "/api/v2/orders", ["product_id", "qty"]),
        ("GET", "/api/v2/orders", ["status"]),
        ("GET", "/api/v2/auth/session", []),
    ]:
        ep = g.submit_observation(PROJECT, "endpoint",
                                  {"host": "api.example.com", "method": method, "path": path},
                                  confidence=Confidence.REPORTED, agent="js", tool="katana",
                                  evidence=[{"kind": "js_match", "uri": js["attributes"]["url"],
                                             "content": f"fetch('{path}')"}])
        g.link(PROJECT, api_node["id"], RelationType.CONTAINS_ENDPOINT.value, ep["id"], agent="js")
        g.link(PROJECT, js["id"], RelationType.REFERENCES.value, ep["id"], agent="js")
        g.link(PROJECT, ep["id"], RelationType.DISCOVERED_FROM.value, js["id"], agent="js")
        for pn in params:
            pm = g.submit_observation(PROJECT, "parameter",
                                      {"endpoint": f"{method} api.example.com{path}", "name": pn,
                                       "location": "query" if method == "GET" else "body"},
                                      confidence=Confidence.HYPOTHESIS, agent="api")
            g.link(PROJECT, ep["id"], RelationType.HAS_PARAMETER.value, pm["id"], agent="api")

    # auth relationship
    sess = g.get_asset(PROJECT, "endpoint:GET api.example.com/api/v2/auth/session")
    users = g.get_asset(PROJECT, "endpoint:GET api.example.com/api/v2/users")
    if sess and users:
        g.link(PROJECT, users["id"], RelationType.AUTHENTICATES_WITH.value, api_node["id"],
               agent="api", confidence=Confidence.HYPOTHESIS)

    # --- Security Agent: one evidenced finding --------------------------------
    find = g.submit_observation(PROJECT, "finding",
                                {"target": "api.example.com", "title": "IDOR on /api/v2/orders",
                                 "severity": "high"},
                                confidence=Confidence.CORROBORATED, agent="security", tool="manual",
                                evidence=[{"kind": "http_response",
                                           "uri": "https://api.example.com/api/v2/orders?status=all",
                                           "content": "200 OK — returned orders for other users"}])
    orders = g.get_asset(PROJECT, "endpoint:GET api.example.com/api/v2/orders")
    if orders:
        g.link(PROJECT, find["id"], RelationType.RELATED_TO.value, orders["id"], agent="security")

    # --- partial testing coverage (so completeness is visibly < 100%) --------
    users = g.get_asset(PROJECT, "endpoint:GET api.example.com/api/v2/users")
    if users:
        g.record_check(PROJECT, users["id"], "authn-required", "tested", agent="security",
                       note="401 without token — auth enforced")
        g.record_check(PROJECT, users["id"], "authz-idor", "tested", agent="security",
                       note="id swap returned 403")
        g.record_check(PROJECT, users["id"], "xss", "not_applicable", agent="security",
                       note="JSON API, no HTML sink")
    if orders:
        g.record_check(PROJECT, orders["id"], "authz-idor", "vulnerable", agent="security",
                       note="status=all leaked other users' orders",
                       evidence={"kind": "http_response",
                                 "uri": "https://api.example.com/api/v2/orders?status=all",
                                 "content": "200 OK — cross-tenant data"})

    # --- human-in-the-loop: analyst confirms the finding, rejects a stale host
    g.review(PROJECT, find["id"], "confirm", reviewer="analyst", note="reproduced manually")
    www = g.get_asset(PROJECT, "subdomain:www.example.com")
    if www:
        g.review(PROJECT, www["id"], "reject", reviewer="analyst", note="marketing site, out of interest")

    s = g.stats(PROJECT)
    cov = g.coverage_summary(PROJECT)
    print(f"Seeded project {PROJECT!r}: {s['nodes_total']} nodes, {s['edges']} edges")
    print("Node types:", s["nodes_by_type"])
    print(f"Coverage: {cov['done_checks']}/{cov['total_checks']} checks "
          f"({(cov['overall_pct'] or 0)*100:.0f}% complete)")


if __name__ == "__main__":
    main()
