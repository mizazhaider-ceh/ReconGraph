"""Graph query, path-finding and export — on top of the same store."""
from __future__ import annotations

import csv
import io
from collections import deque

from sqlalchemy import or_, select

from recongraph.core.models import Edge, Node, Project
from recongraph.db.session import session_scope


def _pid(s, project: str) -> str:
    p = s.scalar(select(Project).where(or_(Project.name == project, Project.id == project)))
    if p is None:
        raise ValueError(f"unknown project {project!r}")
    return p.id


def find_path(project: str, source_id: str, target_id: str, max_depth: int = 6) -> dict:
    """Shortest relationship chain between two assets (BFS, edges undirected)."""
    with session_scope() as s:
        pid = _pid(s, project)
        edges = s.scalars(select(Edge).where(Edge.project_id == pid)).all()
        adj: dict[str, list[tuple[str, Edge]]] = {}
        for e in edges:
            adj.setdefault(e.source_id, []).append((e.target_id, e))
            adj.setdefault(e.target_id, []).append((e.source_id, e))

        q = deque([(source_id, [])])
        seen = {source_id}
        while q:
            cur, path = q.popleft()
            if cur == target_id:
                node_ids = [source_id] + [step["to"] for step in path]
                nodes = {
                    n.id: {"id": n.id, "type": n.type, "key": n.key}
                    for n in s.scalars(select(Node).where(Node.id.in_(node_ids))).all()
                }
                return {"found": True, "hops": len(path), "path": path, "nodes": nodes}
            if len(path) >= max_depth:
                continue
            for nxt, e in adj.get(cur, ()):
                if nxt in seen:
                    continue
                seen.add(nxt)
                direction = "->" if e.source_id == cur else "<-"
                q.append((nxt, path + [{"relation": e.relation, "direction": direction, "to": nxt}]))
        return {"found": False, "hops": None, "path": [], "nodes": {}}


def structured_query(project: str, spec: dict, limit: int = 200) -> list[dict]:
    """Safe structured query (no eval). Supported keys:
      type, scope_status, min_confidence, key_contains, has_param_named, tag (via signals).
    """
    from recongraph.core.signals import score_node

    with session_scope() as s:
        pid = _pid(s, project)
        stmt = select(Node).where(Node.project_id == pid)
        if spec.get("type"):
            stmt = stmt.where(Node.type == spec["type"])
        if spec.get("scope_status"):
            stmt = stmt.where(Node.scope_status == spec["scope_status"])
        if spec.get("min_confidence"):
            stmt = stmt.where(Node.confidence >= float(spec["min_confidence"]))
        rows = s.scalars(stmt.limit(2000)).all()

        kc = (spec.get("key_contains") or "").lower()
        param = (spec.get("has_param_named") or "").lower()
        want_tag = spec.get("tag")
        out = []
        for n in rows:
            if kc and kc not in n.key.lower():
                continue
            if param and f":{param}" not in n.key.lower():
                continue
            d = {"id": n.id, "type": n.type, "key": n.key, "confidence": round(n.confidence, 3),
                 "scope_status": n.scope_status, "attributes": n.attributes or {}}
            sig = score_node(d)
            if want_tag and want_tag not in sig["tags"]:
                continue
            d["signal"] = sig
            out.append(d)
        out.sort(key=lambda x: x["signal"]["score"], reverse=True)
        return out[:limit]


def export_graph(project: str, fmt: str = "json") -> tuple[str, str]:
    """Return (content, media_type). fmt: json | graphml | csv."""
    with session_scope() as s:
        pid = _pid(s, project)
        nodes = s.scalars(select(Node).where(Node.project_id == pid)).all()
        edges = s.scalars(select(Edge).where(Edge.project_id == pid)).all()

        if fmt == "json":
            import json
            data = {
                "nodes": [{"id": n.id, "type": n.type, "key": n.key, "confidence": n.confidence,
                           "scope_status": n.scope_status, "attributes": n.attributes} for n in nodes],
                "edges": [{"source": e.source_id, "relation": e.relation, "target": e.target_id,
                           "confidence": e.confidence} for e in edges],
            }
            return json.dumps(data, indent=2, default=str), "application/json"

        if fmt == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["id", "type", "key", "confidence", "scope_status"])
            for n in nodes:
                w.writerow([n.id, n.type, n.key, round(n.confidence, 3), n.scope_status])
            return buf.getvalue(), "text/csv"

        if fmt == "graphml":
            def esc(x):
                return (str(x).replace("&", "&amp;").replace("<", "&lt;")
                        .replace(">", "&gt;").replace('"', "&quot;"))
            parts = ['<?xml version="1.0" encoding="UTF-8"?>',
                     '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
                     '<key id="type" for="node" attr.name="type" attr.type="string"/>',
                     '<key id="key" for="node" attr.name="key" attr.type="string"/>',
                     '<key id="rel" for="edge" attr.name="relation" attr.type="string"/>',
                     '<graph edgedefault="directed">']
            for n in nodes:
                parts.append(f'<node id="{esc(n.id)}"><data key="type">{esc(n.type)}</data>'
                             f'<data key="key">{esc(n.key)}</data></node>')
            for i, e in enumerate(edges):
                parts.append(f'<edge id="e{i}" source="{esc(e.source_id)}" target="{esc(e.target_id)}">'
                             f'<data key="rel">{esc(e.relation)}</data></edge>')
            parts.append("</graph></graphml>")
            return "\n".join(parts), "application/xml"

        raise ValueError(f"unknown export format {fmt!r} (json|graphml|csv)")
