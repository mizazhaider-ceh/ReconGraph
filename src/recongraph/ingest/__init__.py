"""Tool ingestion — turn real recon output into graph observations.

Supports the output bug hunters already produce, as plaintext OR JSON lines:
  subfinder, dnsx, httpx, katana/gau/waybackurls, nuclei, and a generic host/URL list.

    cat subs.txt      | recongraph ingest subfinder -p acme
    httpx -json       | recongraph ingest httpx -p acme
    katana -jc        | recongraph ingest katana -p acme
    nuclei -jsonl     | recongraph ingest nuclei -p acme

Everything flows through submit_observation, so dedup, scope, provenance, confidence
and evidence all apply — ingestion can never corrupt or expand the graph.
"""
from __future__ import annotations

import json
from urllib.parse import urlsplit

from recongraph.core.schema import Confidence, RelationType

SUPPORTED = ["subfinder", "dnsx", "httpx", "katana", "urls", "nuclei", "hosts"]


def _lines(text: str):
    for ln in text.splitlines():
        ln = ln.strip()
        if ln:
            yield ln


def _maybe_json(line: str):
    if line[:1] in "{[":
        try:
            return json.loads(line)
        except ValueError:
            return None
    return None


def ingest(store, project: str, tool: str, text: str, agent: str | None = None) -> dict:
    tool = tool.lower()
    if tool not in SUPPORTED:
        raise ValueError(f"unsupported tool {tool!r}; one of {SUPPORTED}")
    agent = agent or f"ingest:{tool}"
    counts = {"nodes": 0, "edges": 0, "findings": 0, "lines": 0, "skipped": 0}

    def node(nt, attrs, conf=Confidence.REPORTED, evidence=None):
        counts["nodes"] += 1
        return store.submit_observation(project, nt, attrs, confidence=conf, agent=agent,
                                        tool=tool, evidence=evidence)

    def link(a, rel, b, conf=Confidence.REPORTED):
        counts["edges"] += 1
        store.link(project, a, rel, b, confidence=conf, agent=agent)

    for line in _lines(text):
        counts["lines"] += 1
        obj = _maybe_json(line)
        try:
            if tool in ("subfinder", "hosts"):
                host = (obj or {}).get("host") if obj else line
                if host:
                    node("subdomain", {"host": host})

            elif tool == "dnsx":
                if obj:
                    host = obj.get("host")
                    ips = obj.get("a") or obj.get("aaaa") or []
                else:
                    parts = line.replace("[", " ").replace("]", " ").split()
                    host = parts[0] if parts else None
                    ips = [p for p in parts[1:] if p.replace(".", "").isdigit() or ":" in p]
                if host:
                    sd = node("subdomain", {"host": host}, Confidence.CORROBORATED)
                    for ip in (ips if isinstance(ips, list) else [ips]):
                        ipn = node("ip", {"ip": ip}, Confidence.CORROBORATED)
                        link(sd["id"], RelationType.RESOLVES_TO.value, ipn["id"], Confidence.CORROBORATED)

            elif tool == "httpx":
                if obj:
                    url = obj.get("url") or obj.get("input")
                    techs = obj.get("tech") or obj.get("technologies") or []
                    server = obj.get("webserver")
                else:
                    url, techs, server = line, [], None
                if not url:
                    counts["skipped"] += 1
                    continue
                app = node("webapp", {"base_url": url}, Confidence.CORROBORATED,
                           evidence=[{"kind": "http_probe", "uri": url,
                                      "content": json.dumps(obj) if obj else url}])
                for t in list(techs) + ([server] if server else []):
                    if not t:
                        continue
                    tn = node("technology", {"name": str(t)})
                    link(app["id"], RelationType.USES_TECHNOLOGY.value, tn["id"])

            elif tool in ("katana", "urls"):
                url = (obj.get("endpoint") or obj.get("url")
                       or (obj.get("request") or {}).get("endpoint")) if obj else line
                if not url:
                    counts["skipped"] += 1
                    continue
                s = urlsplit(url if "://" in url else f"https://{url}")
                host, path = s.hostname or "", s.path or "/"
                if path.endswith(".js") or path.endswith(".mjs"):
                    node("jsfile", {"url": url}, Confidence.CORROBORATED)
                else:
                    node("endpoint", {"host": host, "method": "GET", "path": path},
                         evidence=[{"kind": "crawl", "uri": url}])

            elif tool == "nuclei":
                if not obj:
                    counts["skipped"] += 1
                    continue
                info = obj.get("info") or {}
                sev = info.get("severity", "info")
                name = info.get("name") or obj.get("template-id") or "nuclei match"
                matched = obj.get("matched-at") or obj.get("host") or ""
                host = urlsplit(matched if "://" in matched else f"https://{matched}").hostname or matched
                f = node("finding",
                         {"target": host, "title": name, "severity": sev,
                          "template": obj.get("template-id")},
                         Confidence.CORROBORATED,
                         evidence=[{"kind": "nuclei", "uri": matched, "content": json.dumps(obj)}])
                counts["findings"] += 1
                counts["nodes"] -= 1  # counted as finding
        except Exception:
            counts["skipped"] += 1

    return counts
