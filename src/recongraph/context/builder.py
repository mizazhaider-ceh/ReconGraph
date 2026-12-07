"""Agent Context Builder — the signature feature.

Instead of handing an agent the entire graph, assemble a small, relevant
intelligence package for its specific task: relevant assets, known technologies,
existing evidence, prior work, explicit unknowns, and the authorization restrictions
it must respect. Less irrelevant context, fewer repeated investigations, lower token
consumption, better continuity, safer decisions.
"""
from __future__ import annotations

from recongraph.core.graph import GraphStore
from recongraph.core.schema import NodeType


class ContextBuilder:
    def __init__(self, store: GraphStore):
        self.store = store

    def build(
        self,
        project: str,
        target: str,
        *,
        purpose: str = "authorized_security_research",
        depth: int = 1,
        max_assets: int = 40,
    ) -> dict:
        store = self.store
        root = store.get_asset(project, target)
        if root is None:
            # treat target as a search term (e.g. a hostname) and take the best match
            matches = store.search(project, target, limit=1)
            if not matches:
                return {"error": f"target {target!r} not found in project"}
            root = store.get_asset(project, matches[0]["id"])

        root_id = root["id"]
        relevant: dict[str, dict] = {root_id: root}
        technologies: list[dict] = []
        evidence_refs: list[dict] = []

        frontier = [root_id]
        seen = {root_id}
        for _ in range(max(depth, 1)):
            nxt: list[str] = []
            for nid in frontier:
                neigh = store.neighbors(project, nid, limit=max_assets)
                for node in neigh["nodes"].values():
                    if node["id"] in seen:
                        continue
                    seen.add(node["id"])
                    if node["type"] == NodeType.TECHNOLOGY.value:
                        technologies.append(node)
                    else:
                        relevant[node["id"]] = node
                        nxt.append(node["id"])
                    if len(relevant) >= max_assets:
                        break
            frontier = nxt
            if not frontier:
                break

        for nid in list(relevant)[:max_assets]:
            for ev in store.get_evidence(project, nid):
                evidence_refs.append({"node_id": nid, **ev})

        gaps = store.get_gaps(project)
        scope = store.get_scope(project)

        # Keep unknowns focused on the relevant subgraph where possible.
        relevant_keys = {n["key"] for n in relevant.values()}
        focused_unknowns = {
            "authorization_not_established": [
                k for k in gaps["unknown_scope"] if k in relevant_keys
            ] or gaps["unknown_scope"][:10],
            "endpoints_without_evidence": [
                k for k in gaps["endpoints_without_evidence"] if k in relevant_keys
            ],
            "unverified_hypotheses": [
                k for k in gaps["unverified_hypotheses"] if k in relevant_keys
            ],
            "stale_observations": [
                k for k in gaps["stale_observations"] if k in relevant_keys
            ],
        }

        return {
            "task": {"purpose": purpose, "target": target},
            "relevant_assets": [
                {"id": n["id"], "type": n["type"], "key": n["key"],
                 "confidence": n["confidence"], "scope_status": n["scope_status"]}
                for n in relevant.values()
            ],
            "known_technologies": [
                {"name": t["key"], "attributes": t["attributes"]} for t in technologies
            ],
            "existing_evidence": evidence_refs,
            "previous_work": store.get_history(project, root_id, limit=20),
            "unknown_information": focused_unknowns,
            "restrictions": {
                "scope": scope["rules"],
                "note": "Agents submit observations only; discovering an asset does NOT "
                        "authorize testing it. Respect scope_status, permitted methods, "
                        "rate budgets and stop conditions.",
            },
        }
