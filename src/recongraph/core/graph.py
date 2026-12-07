"""GraphStore — the engine behind every interface (SDK, MCP, REST, CLI).

All reads return plain JSON-serializable dicts so the same results flow through
the Python SDK, the MCP tools, the REST API and the CLI unchanged.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import and_, func, or_, select

from recongraph.core import checks as check_cat
from recongraph.core import identity, scope as scope_mod, signals, trust
from recongraph.core.events import bus
from recongraph.core.models import (
    AuditLog,
    Coverage,
    Edge,
    Evidence,
    Node,
    Observation,
    Project,
    Scope,
)
from recongraph.core.schema import (
    Confidence,
    NodeType,
    ObservationStatus,
    RelationType,
    ScopeStatus,
)
from recongraph.db.session import init_db, session_scope


class GraphError(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _node_dict(n: Node) -> dict[str, Any]:
    return {
        "id": n.id,
        "type": n.type,
        "key": n.key,
        "label": n.label,
        "attributes": n.attributes or {},
        "confidence": round(n.confidence, 4),
        "scope_status": n.scope_status,
        "observation_count": n.observation_count,
        "is_hypothesis": trust.is_hypothesis(n.confidence),
        "is_stale": trust.is_stale(n.last_seen),
        "first_seen": n.first_seen.isoformat(),
        "last_seen": n.last_seen.isoformat(),
    }


def _edge_dict(e: Edge) -> dict[str, Any]:
    return {
        "id": e.id,
        "source_id": e.source_id,
        "relation": e.relation,
        "target_id": e.target_id,
        "attributes": e.attributes or {},
        "confidence": round(e.confidence, 4),
        "observation_count": e.observation_count,
        "first_seen": e.first_seen.isoformat(),
        "last_seen": e.last_seen.isoformat(),
    }


class GraphStore:
    def __init__(self, database_url: str | None = None):
        init_db(database_url)

    # ---- projects -----------------------------------------------------------
    def ensure_project(self, name: str) -> str:
        with session_scope() as s:
            proj = s.scalar(select(Project).where(Project.name == name))
            if proj is None:
                proj = Project(name=name)
                s.add(proj)
                s.flush()
            return proj.id

    def _project_id(self, s, project: str) -> str:
        proj = s.scalar(select(Project).where(or_(Project.name == project, Project.id == project)))
        if proj is None:
            raise GraphError(f"unknown project: {project!r} (call ensure_project first)")
        return proj.id

    def _scopes(self, s, pid: str) -> list[dict]:
        rows = s.scalars(select(Scope).where(Scope.project_id == pid)).all()
        return [{"pattern": r.pattern, "permission": r.permission} for r in rows]

    # ---- scope (operator only) ---------------------------------------------
    def add_scope(
        self, project: str, pattern: str, permission: str = "in",
        methods: list[str] | None = None, rate_budget: int | None = None, notes: str = "",
    ) -> dict:
        with session_scope() as s:
            pid = self._project_id(s, project)
            row = Scope(
                project_id=pid, pattern=pattern, permission=permission,
                methods=methods or [], rate_budget=rate_budget, notes=notes,
            )
            s.add(row)
            s.flush()
            self._audit(s, pid, "operator", "add_scope", pattern,
                        {"permission": permission, "methods": methods, "rate_budget": rate_budget})
            self._readjudicate(s, pid)
            return {"id": row.id, "pattern": pattern, "permission": permission}

    def get_scope(self, project: str) -> dict:
        with session_scope() as s:
            pid = self._project_id(s, project)
            rows = s.scalars(select(Scope).where(Scope.project_id == pid)).all()
            return {
                "project": project,
                "rules": [
                    {"pattern": r.pattern, "permission": r.permission, "methods": r.methods,
                     "rate_budget": r.rate_budget, "notes": r.notes}
                    for r in rows
                ],
            }

    def _readjudicate(self, s, pid: str) -> None:
        scopes = self._scopes(s, pid)
        for n in s.scalars(select(Node).where(Node.project_id == pid)).all():
            host = identity.host_of(NodeType(n.type), n.attributes or {}, n.key)
            n.scope_status = scope_mod.adjudicate(host, scopes).value

    # ---- observation submission (the only write path for agents) ------------
    def submit_observation(
        self,
        project: str,
        node_type: str | None = None,
        attributes: dict | None = None,
        *,
        confidence: float = Confidence.REPORTED,
        agent: str = "unknown",
        tool: str | None = None,
        evidence: list[dict] | None = None,
        label: str | None = None,
    ) -> dict:
        """Submit a NODE discovery. Validated, normalized, deduped and reconciled."""
        if not node_type:
            raise GraphError("node_type is required")
        try:
            ntype = NodeType(node_type)
        except ValueError as e:
            raise GraphError(f"unknown node_type {node_type!r}; see schema.node_types()") from e

        attributes = dict(attributes or {})
        confidence = Confidence.clamp(confidence)
        try:
            key = identity.identity_key(ntype, attributes)
        except ValueError as e:
            raise GraphError(str(e)) from e

        with session_scope() as s:
            pid = self._project_id(s, project)
            obs = Observation(
                project_id=pid, kind="node", payload={"type": ntype.value, "attributes": attributes},
                confidence=confidence, agent=agent, tool=tool, status=ObservationStatus.PENDING.value,
            )
            s.add(obs)
            s.flush()

            existing = s.scalar(
                select(Node).where(
                    and_(Node.project_id == pid, Node.type == ntype.value, Node.key == key)
                )
            )
            scopes = self._scopes(s, pid)
            host = identity.host_of(ntype, attributes, key)
            scope_status = scope_mod.adjudicate(host, scopes).value
            created = existing is None

            if existing is None:
                node = Node(
                    project_id=pid, type=ntype.value, key=key,
                    label=label or key, attributes=attributes, confidence=confidence,
                    scope_status=scope_status, observation_count=1,
                )
                s.add(node)
                s.flush()
                conflicts: list[dict] = []
            else:
                node = existing
                merged, conflicts = trust.merge_attributes(
                    node.attributes or {}, attributes, confidence, node.confidence
                )
                node.attributes = merged
                node.confidence = Confidence.combine(node.confidence, confidence)
                node.observation_count += 1
                node.last_seen = _now()
                node.scope_status = scope_status
                if label:
                    node.label = label

            for ev in evidence or []:
                self._attach_evidence(s, pid, node_id=node.id, agent=agent, ev=ev)

            obs.status = (ObservationStatus.CONFLICT if conflicts else ObservationStatus.MERGED).value
            obs.resolved_node_id = node.id
            if conflicts:
                obs.note = f"{len(conflicts)} attribute conflict(s)"

            self._audit(
                s, pid, agent, "submit_observation" if created else "update_observation",
                f"{ntype.value}:{key}",
                {"confidence": confidence, "conflicts": conflicts, "scope_status": scope_status,
                 "tool": tool},
            )
            s.flush()
            result = _node_dict(node)
            result.update({"created": created, "conflicts": conflicts, "observation_id": obs.id})
        bus.publish(project, {"event": "node.created" if created else "node.updated",
                              "agent": agent, "node_id": result["id"], "type": result["type"],
                              "key": result["key"], "confidence": result["confidence"],
                              "scope_status": result["scope_status"]})
        return result

    def link(
        self,
        project: str,
        source: dict | str,
        relation: str,
        target: dict | str,
        *,
        confidence: float = Confidence.REPORTED,
        agent: str = "unknown",
        attributes: dict | None = None,
    ) -> dict:
        """Create/reinforce a relationship. source/target are node ids or
        {"type":..., "attributes":...} specs (auto-submitted if new)."""
        try:
            rel = RelationType(relation)
        except ValueError as e:
            raise GraphError(f"unknown relation {relation!r}; see schema.relation_types()") from e

        src_id = self._resolve_ref(project, source, agent)
        tgt_id = self._resolve_ref(project, target, agent)

        with session_scope() as s:
            pid = self._project_id(s, project)
            obs = Observation(
                project_id=pid, kind="edge",
                payload={"source": src_id, "relation": rel.value, "target": tgt_id,
                         "attributes": attributes or {}},
                confidence=Confidence.clamp(confidence), agent=agent,
                status=ObservationStatus.PENDING.value,
            )
            s.add(obs)
            s.flush()

            existing = s.scalar(
                select(Edge).where(
                    and_(Edge.project_id == pid, Edge.source_id == src_id,
                         Edge.relation == rel.value, Edge.target_id == tgt_id)
                )
            )
            if existing is None:
                edge = Edge(
                    project_id=pid, source_id=src_id, relation=rel.value, target_id=tgt_id,
                    attributes=attributes or {}, confidence=Confidence.clamp(confidence),
                    observation_count=1,
                )
                s.add(edge)
                s.flush()
                created = True
            else:
                edge = existing
                edge.confidence = Confidence.combine(edge.confidence, confidence)
                edge.observation_count += 1
                edge.last_seen = _now()
                if attributes:
                    edge.attributes = {**(edge.attributes or {}), **attributes}
                created = False

            obs.status = ObservationStatus.MERGED.value
            obs.resolved_edge_id = edge.id
            self._audit(s, pid, agent, "link", f"{src_id} -{rel.value}-> {tgt_id}",
                        {"confidence": confidence})
            s.flush()
            r = _edge_dict(edge)
            r["created"] = created
        bus.publish(project, {"event": "edge.created" if r["created"] else "edge.updated",
                              "agent": agent, "relation": rel.value,
                              "source_id": src_id, "target_id": tgt_id})
        return r

    def _resolve_ref(self, project: str, ref: dict | str, agent: str) -> str:
        if isinstance(ref, str):
            return ref
        node = self.submit_observation(
            project, node_type=ref["type"], attributes=ref.get("attributes", {}),
            confidence=ref.get("confidence", Confidence.HYPOTHESIS), agent=agent,
        )
        return node["id"]

    # ---- evidence -----------------------------------------------------------
    def _attach_evidence(self, s, pid: str, *, node_id: str | None = None,
                         edge_id: str | None = None, agent: str, ev: dict) -> Evidence:
        content = ev.get("content")
        sha = ev.get("sha256")
        if not sha and content is not None:
            sha = hashlib.sha256(str(content).encode("utf-8", "replace")).hexdigest()
        row = Evidence(
            project_id=pid, node_id=node_id, edge_id=edge_id,
            kind=ev.get("kind", "artifact"), uri=ev.get("uri"), content=content,
            sha256=sha, agent=agent,
        )
        s.add(row)
        s.flush()
        return row

    def link_evidence(self, project: str, node_id: str, evidence: dict, agent: str = "unknown") -> dict:
        with session_scope() as s:
            pid = self._project_id(s, project)
            node = s.get(Node, node_id)
            if node is None or node.project_id != pid:
                raise GraphError(f"node {node_id} not found in project")
            row = self._attach_evidence(s, pid, node_id=node_id, agent=agent, ev=evidence)
            # evidence raises confidence toward CONFIRMED
            node.confidence = Confidence.combine(node.confidence, Confidence.CORROBORATED)
            node.last_seen = _now()
            self._audit(s, pid, agent, "link_evidence", node_id, {"evidence_id": row.id})
            return {"evidence_id": row.id, "node_id": node_id, "sha256": row.sha256}

    def get_evidence(self, project: str, node_id: str) -> list[dict]:
        with session_scope() as s:
            pid = self._project_id(s, project)
            rows = s.scalars(
                select(Evidence).where(
                    and_(Evidence.project_id == pid, Evidence.node_id == node_id)
                )
            ).all()
            return [
                {"id": r.id, "kind": r.kind, "uri": r.uri, "sha256": r.sha256,
                 "agent": r.agent, "has_content": r.content is not None,
                 "created_at": r.created_at.isoformat()}
                for r in rows
            ]

    # ---- reads --------------------------------------------------------------
    def get_asset(self, project: str, asset_id: str) -> dict | None:
        with session_scope() as s:
            pid = self._project_id(s, project)
            node = s.get(Node, asset_id)
            if node is None or node.project_id != pid:
                # allow lookup by "type:key"
                if ":" in asset_id:
                    t, _, k = asset_id.partition(":")
                    node = s.scalar(
                        select(Node).where(
                            and_(Node.project_id == pid, Node.type == t, Node.key == k)
                        )
                    )
                if node is None:
                    return None
            d = _node_dict(node)
            d["evidence_count"] = s.scalar(
                select(func.count()).select_from(Evidence).where(Evidence.node_id == node.id)
            )
            d["signal"] = signals.score_node(d)
            d["playbook"] = signals.playbook_for(d["signal"]["tags"])
            d["completeness"] = self._completeness(s, pid, node)
            d["review"] = (node.attributes or {}).get("_review")
            return d

    def search(
        self, project: str, query: str = "", *, node_type: str | None = None,
        scope_status: str | None = None, min_confidence: float = 0.0, limit: int = 50,
    ) -> list[dict]:
        with session_scope() as s:
            pid = self._project_id(s, project)
            stmt = select(Node).where(Node.project_id == pid)
            if node_type:
                stmt = stmt.where(Node.type == node_type)
            if scope_status:
                stmt = stmt.where(Node.scope_status == scope_status)
            if min_confidence:
                stmt = stmt.where(Node.confidence >= min_confidence)
            if query:
                like = f"%{query.lower()}%"
                stmt = stmt.where(
                    or_(func.lower(Node.key).like(like), func.lower(Node.label).like(like))
                )
            stmt = stmt.order_by(Node.last_seen.desc()).limit(limit)
            return [_node_dict(n) for n in s.scalars(stmt).all()]

    def neighbors(
        self, project: str, asset_id: str, *, relation: str | None = None,
        direction: str = "both", limit: int = 100,
    ) -> dict:
        with session_scope() as s:
            pid = self._project_id(s, project)
            out_stmt = select(Edge).where(and_(Edge.project_id == pid, Edge.source_id == asset_id))
            in_stmt = select(Edge).where(and_(Edge.project_id == pid, Edge.target_id == asset_id))
            if relation:
                out_stmt = out_stmt.where(Edge.relation == relation)
                in_stmt = in_stmt.where(Edge.relation == relation)

            edges: list[Edge] = []
            if direction in ("both", "out"):
                edges += list(s.scalars(out_stmt.limit(limit)).all())
            if direction in ("both", "in"):
                edges += list(s.scalars(in_stmt.limit(limit)).all())

            node_ids = {e.source_id for e in edges} | {e.target_id for e in edges}
            nodes = {
                n.id: _node_dict(n)
                for n in s.scalars(select(Node).where(Node.id.in_(node_ids))).all()
            }
            return {
                "asset_id": asset_id,
                "edges": [_edge_dict(e) for e in edges],
                "nodes": nodes,
            }

    def get_history(self, project: str, asset_id: str, limit: int = 100) -> list[dict]:
        with session_scope() as s:
            pid = self._project_id(s, project)
            rows = s.scalars(
                select(Observation).where(
                    and_(Observation.project_id == pid, Observation.resolved_node_id == asset_id)
                ).order_by(Observation.created_at.desc()).limit(limit)
            ).all()
            return [
                {"id": r.id, "agent": r.agent, "tool": r.tool, "confidence": r.confidence,
                 "status": r.status, "note": r.note, "created_at": r.created_at.isoformat(),
                 "payload": r.payload}
                for r in rows
            ]

    def get_changes(self, project: str, since: str | datetime, limit: int = 200) -> dict:
        if isinstance(since, str):
            since = datetime.fromisoformat(since)
        with session_scope() as s:
            pid = self._project_id(s, project)
            new_nodes = s.scalars(
                select(Node).where(
                    and_(Node.project_id == pid, Node.first_seen >= since)
                ).order_by(Node.first_seen.desc()).limit(limit)
            ).all()
            updated = s.scalars(
                select(Node).where(
                    and_(Node.project_id == pid, Node.last_seen >= since,
                         Node.first_seen < since)
                ).order_by(Node.last_seen.desc()).limit(limit)
            ).all()
            return {
                "since": since.isoformat(),
                "new": [_node_dict(n) for n in new_nodes],
                "updated": [_node_dict(n) for n in updated],
            }

    def get_gaps(self, project: str, scope_status: str = "in_scope") -> dict:
        """Knowledge-gap detection: unresolved relationships, missing evidence, stale/unknown."""
        with session_scope() as s:
            pid = self._project_id(s, project)
            base = select(Node).where(Node.project_id == pid)
            if scope_status:
                base = base.where(Node.scope_status == scope_status)
            nodes = s.scalars(base).all()

            edge_src = {
                r[0] for r in s.execute(
                    select(Edge.source_id).where(Edge.project_id == pid)
                ).all()
            }
            ev_nodes = {
                r[0] for r in s.execute(
                    select(Evidence.node_id).where(Evidence.project_id == pid)
                ).all() if r[0]
            }

            unresolved_subdomains, apps_without_tech, endpoints_without_evidence = [], [], []
            hypotheses, stale, unknown_scope, claimed_without_evidence = [], [], [], []
            for n in nodes:
                if n.type == NodeType.SUBDOMAIN.value and n.id not in edge_src:
                    unresolved_subdomains.append(n.key)
                if n.type == NodeType.WEBAPP.value and n.id not in edge_src:
                    apps_without_tech.append(n.key)
                if n.type in (NodeType.ENDPOINT.value, NodeType.API.value) and n.id not in ev_nodes:
                    endpoints_without_evidence.append(n.key)
                # grounding: a FINDING with no evidence is a possible hallucination
                if n.type == NodeType.FINDING.value and n.id not in ev_nodes:
                    claimed_without_evidence.append(n.key)
                if trust.is_hypothesis(n.confidence):
                    hypotheses.append(n.key)
                if trust.is_stale(n.last_seen):
                    stale.append(n.key)
                if n.scope_status == ScopeStatus.UNKNOWN.value:
                    unknown_scope.append(n.key)
            return {
                "unresolved_subdomains": unresolved_subdomains,
                "apps_without_technology": apps_without_tech,
                "endpoints_without_evidence": endpoints_without_evidence,
                "claimed_without_evidence": claimed_without_evidence,
                "unverified_hypotheses": hypotheses,
                "stale_observations": stale,
                "unknown_scope": unknown_scope,
            }

    def find_duplicates(self, project: str) -> list[dict]:
        """Candidate near-duplicates the identity layer did not auto-merge
        (e.g. same host across subdomain/webapp, or technology name collisions)."""
        with session_scope() as s:
            pid = self._project_id(s, project)
            nodes = s.scalars(select(Node).where(Node.project_id == pid)).all()
            by_host: dict[str, list[str]] = {}
            for n in nodes:
                host = identity.host_of(NodeType(n.type), n.attributes or {}, n.key)
                if host:
                    by_host.setdefault(host, []).append(f"{n.type}:{n.key}")
            return [
                {"host": h, "nodes": members}
                for h, members in by_host.items() if len(members) > 1
            ]

    # ---- audit --------------------------------------------------------------
    def _audit(self, s, pid: str, agent: str, action: str, target: str, detail: dict) -> None:
        s.add(AuditLog(project_id=pid, agent=agent, action=action, target=target, detail=detail))

    def get_audit(self, project: str, limit: int = 100) -> list[dict]:
        with session_scope() as s:
            pid = self._project_id(s, project)
            rows = s.scalars(
                select(AuditLog).where(AuditLog.project_id == pid)
                .order_by(AuditLog.created_at.desc()).limit(limit)
            ).all()
            return [
                {"agent": r.agent, "action": r.action, "target": r.target,
                 "detail": r.detail, "created_at": r.created_at.isoformat()}
                for r in rows
            ]

    # ---- coverage engine (anti-hallucination / completeness) ----------------
    def _completeness(self, s, pid: str, node: Node) -> dict:
        applicable = check_cat.applicable_checks(node.type)
        if not applicable:
            return {"applicable": 0, "done": 0, "pct": None}
        rows = s.scalars(
            select(Coverage).where(
                and_(Coverage.project_id == pid, Coverage.node_id == node.id)
            )
        ).all()
        done = sum(1 for r in rows if r.status in check_cat.DONE_STATES
                   and r.check in applicable)
        return {"applicable": len(applicable), "done": done,
                "pct": round(done / len(applicable), 3)}

    def get_coverage(self, project: str, asset_id: str) -> dict:
        with session_scope() as s:
            pid = self._project_id(s, project)
            node = s.get(Node, asset_id)
            if node is None or node.project_id != pid:
                raise GraphError(f"asset {asset_id} not found")
            applicable = check_cat.applicable_checks(node.type)
            rows = {r.check: r for r in s.scalars(
                select(Coverage).where(
                    and_(Coverage.project_id == pid, Coverage.node_id == node.id)
                )).all()}
            checklist = []
            for c in applicable:
                r = rows.get(c)
                info = check_cat.check_info(c)
                checklist.append({
                    **info,
                    "status": r.status if r else "pending",
                    "done": bool(r and r.status in check_cat.DONE_STATES),
                    "grounded": bool(r and (r.evidence_id or r.note)),
                    "agent": r.agent if r else None,
                    "note": r.note if r else "",
                })
            done = sum(1 for c in checklist if c["done"])
            return {
                "asset_id": node.id, "type": node.type, "key": node.key,
                "completeness": round(done / len(applicable), 3) if applicable else None,
                "applicable": len(applicable), "done": done,
                "checklist": checklist,
            }

    def record_check(self, project: str, asset_id: str, check: str, status: str,
                     *, agent: str = "unknown", note: str = "",
                     evidence: dict | None = None) -> dict:
        if status not in check_cat.VALID_STATES:
            raise GraphError(f"invalid status {status!r}; one of {sorted(check_cat.VALID_STATES)}")
        with session_scope() as s:
            pid = self._project_id(s, project)
            node = s.get(Node, asset_id)
            if node is None or node.project_id != pid:
                raise GraphError(f"asset {asset_id} not found")
            ev_id = None
            if evidence:
                ev = self._attach_evidence(s, pid, node_id=node.id, agent=agent, ev=evidence)
                ev_id = ev.id
            row = s.scalar(select(Coverage).where(
                and_(Coverage.project_id == pid, Coverage.node_id == node.id,
                     Coverage.check == check)))
            if row is None:
                row = Coverage(project_id=pid, node_id=node.id, check=check, status=status,
                               agent=agent, note=note, evidence_id=ev_id)
                s.add(row)
            else:
                row.status = status
                row.agent = agent
                if note:
                    row.note = note
                if ev_id:
                    row.evidence_id = ev_id
            self._audit(s, pid, agent, "record_check", f"{node.key}:{check}",
                        {"status": status, "grounded": bool(ev_id or note)})
            comp = self._completeness(s, pid, node)
            s.flush()
        bus.publish(project, {"event": "coverage.updated", "agent": agent,
                              "node_id": asset_id, "key": node.key, "check": check,
                              "status": status, "completeness": comp["pct"]})
        return {"asset_id": asset_id, "check": check, "status": status, "completeness": comp}

    def get_worklist(self, project: str, limit: int = 100,
                     scope_status: str | None = "in_scope") -> list[dict]:
        """Everything still untested, ranked by asset priority. The anti-skip list:
        if it is in here, the AI has NOT covered it yet."""
        with session_scope() as s:
            pid = self._project_id(s, project)
            stmt = select(Node).where(Node.project_id == pid)
            if scope_status:
                stmt = stmt.where(Node.scope_status == scope_status)
            nodes = s.scalars(stmt).all()
            done_map: dict[str, set[str]] = {}
            for r in s.scalars(select(Coverage).where(Coverage.project_id == pid)).all():
                if r.status in check_cat.DONE_STATES:
                    done_map.setdefault(r.node_id, set()).add(r.check)
            items = []
            for n in nodes:
                nd = _node_dict(n)
                score = signals.score_node(nd)["score"]
                done = done_map.get(n.id, set())
                for c in check_cat.applicable_checks(n.type):
                    if c in done:
                        continue
                    info = check_cat.check_info(c)
                    items.append({"asset_id": n.id, "type": n.type, "key": n.key,
                                  "check": c, "title": info["title"], "class": info["class"],
                                  "priority": score})
            items.sort(key=lambda x: x["priority"], reverse=True)
            return items[:limit]

    def coverage_summary(self, project: str, scope_status: str | None = "in_scope") -> dict:
        with session_scope() as s:
            pid = self._project_id(s, project)
            stmt = select(Node).where(Node.project_id == pid)
            if scope_status:
                stmt = stmt.where(Node.scope_status == scope_status)
            nodes = s.scalars(stmt).all()
            done_map: dict[str, int] = {}
            for r in s.scalars(select(Coverage).where(Coverage.project_id == pid)).all():
                if r.status in check_cat.DONE_STATES:
                    done_map[r.node_id] = done_map.get(r.node_id, 0) + 1
            total_applicable = total_done = covered_assets = 0
            rows = []
            for n in nodes:
                appl = check_cat.applicable_checks(n.type)
                if not appl:
                    continue
                done = min(done_map.get(n.id, 0), len(appl))
                total_applicable += len(appl)
                total_done += done
                if done:
                    covered_assets += 1
                rows.append({"asset_id": n.id, "type": n.type, "key": n.key,
                             "done": done, "applicable": len(appl),
                             "pct": round(done / len(appl), 3)})
            rows.sort(key=lambda r: r["pct"])
            return {
                "overall_pct": round(total_done / total_applicable, 3) if total_applicable else None,
                "total_checks": total_applicable, "done_checks": total_done,
                "assets": len(rows), "assets_started": covered_assets,
                "least_covered": rows[:30],
            }

    # ---- human-in-the-loop curation -----------------------------------------
    def review(self, project: str, asset_id: str, verdict: str,
               *, reviewer: str = "analyst", note: str = "") -> dict:
        """A human confirms / rejects / flags an AI observation.
        verdict: confirm | reject | flag."""
        if verdict not in ("confirm", "reject", "flag"):
            raise GraphError("verdict must be confirm|reject|flag")
        with session_scope() as s:
            pid = self._project_id(s, project)
            node = s.get(Node, asset_id)
            if node is None or node.project_id != pid:
                raise GraphError(f"asset {asset_id} not found")
            attrs = dict(node.attributes or {})
            attrs["_review"] = {"verdict": verdict, "by": reviewer, "note": note,
                                "at": _now().isoformat()}
            node.attributes = attrs
            if verdict == "confirm":
                node.confidence = Confidence.CONFIRMED
            elif verdict == "reject":
                node.confidence = 0.05
            node.last_seen = _now()
            self._audit(s, pid, reviewer, "review", node.key, {"verdict": verdict, "note": note})
            s.flush()
            r = _node_dict(node)
        bus.publish(project, {"event": "asset.reviewed", "agent": reviewer,
                              "node_id": asset_id, "key": node.key, "verdict": verdict})
        return r

    def edit_asset(self, project: str, asset_id: str, attributes: dict,
                   *, reviewer: str = "analyst") -> dict:
        """Human edit: provided attributes win over the AI's (human curation)."""
        with session_scope() as s:
            pid = self._project_id(s, project)
            node = s.get(Node, asset_id)
            if node is None or node.project_id != pid:
                raise GraphError(f"asset {asset_id} not found")
            merged = {**(node.attributes or {}), **(attributes or {})}
            merged["_edited_by"] = reviewer
            node.attributes = merged
            node.last_seen = _now()
            self._audit(s, pid, reviewer, "edit_asset", node.key, {"fields": list(attributes)})
            s.flush()
            r = _node_dict(node)
        bus.publish(project, {"event": "asset.edited", "agent": reviewer,
                              "node_id": asset_id, "key": node.key})
        return r

    def get_priorities(self, project: str, limit: int = 25,
                       scope_status: str | None = "in_scope") -> list[dict]:
        """Rank assets by attack-surface interest for a bug hunter."""
        nodes = self.search(project, "", scope_status=scope_status, limit=2000)
        scored = []
        for n in nodes:
            sig = signals.score_node(n)
            if sig["score"] <= 0:
                continue
            scored.append({"id": n["id"], "type": n["type"], "key": n["key"],
                           "confidence": n["confidence"], "scope_status": n["scope_status"],
                           "score": sig["score"], "tags": sig["tags"], "reasons": sig["reasons"]})
        scored.sort(key=lambda x: x["score"], reverse=True)
        return scored[:limit]

    def get_playbook(self, project: str, asset_id: str) -> dict:
        node = self.get_asset(project, asset_id)
        if node is None:
            raise GraphError(f"asset {asset_id} not found")
        return {"asset": node["key"], "type": node["type"], "signal": node["signal"],
                "playbook": node["playbook"]}

    def stats(self, project: str) -> dict:
        with session_scope() as s:
            pid = self._project_id(s, project)
            by_type = dict(
                s.execute(
                    select(Node.type, func.count()).where(Node.project_id == pid)
                    .group_by(Node.type)
                ).all()
            )
            edges = s.scalar(select(func.count()).select_from(Edge).where(Edge.project_id == pid))
            return {"nodes_by_type": by_type, "edges": edges,
                    "nodes_total": sum(by_type.values())}
