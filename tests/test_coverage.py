"""Anti-hallucination layer: coverage/completeness, worklist, grounding, human review."""
from __future__ import annotations

import pytest

from recongraph.core.checks import applicable_checks
from recongraph.core.graph import GraphError, GraphStore
from recongraph.core.signals import score_node


@pytest.fixture()
def store(tmp_path):
    g = GraphStore(f"sqlite:///{tmp_path}/c.db")
    g.ensure_project("c")
    g.add_scope("c", "*.example.com", "in")
    return g


def _endpoint(store):
    return store.submit_observation("c", "endpoint",
                                    {"host": "api.example.com", "method": "GET", "path": "/u"})


def test_coverage_starts_all_pending(store):
    ep = _endpoint(store)
    cov = store.get_coverage("c", ep["id"])
    assert cov["applicable"] == len(applicable_checks("endpoint"))
    assert cov["done"] == 0 and cov["completeness"] == 0.0
    assert all(c["status"] == "pending" for c in cov["checklist"])


def test_record_check_advances_completeness(store):
    ep = _endpoint(store)
    store.record_check("c", ep["id"], "authz-idor", "tested", note="swapped id, 403")
    cov = store.get_coverage("c", ep["id"])
    done = [c for c in cov["checklist"] if c["check"] == "authz-idor"][0]
    assert done["status"] == "tested" and done["done"] and done["grounded"]
    assert cov["done"] == 1 and cov["completeness"] > 0


def test_invalid_status_rejected(store):
    ep = _endpoint(store)
    with pytest.raises(GraphError):
        store.record_check("c", ep["id"], "xss", "banana")


def test_worklist_lists_untested_and_shrinks(store):
    ep = _endpoint(store)
    before = store.get_worklist("c")
    n_before = len([w for w in before if w["asset_id"] == ep["id"]])
    assert n_before == len(applicable_checks("endpoint"))
    store.record_check("c", ep["id"], "xss", "tested", note="no reflection")
    after = store.get_worklist("c")
    n_after = len([w for w in after if w["asset_id"] == ep["id"]])
    assert n_after == n_before - 1
    assert not any(w["check"] == "xss" and w["asset_id"] == ep["id"] for w in after)


def test_worklist_ranked_by_priority(store):
    hi = store.submit_observation("c", "endpoint",
                                  {"host": "api.example.com", "method": "POST", "path": "/auth/login"})
    lo = store.submit_observation("c", "endpoint",
                                  {"host": "api.example.com", "method": "GET", "path": "/img/x"})
    wl = store.get_worklist("c")
    # the first worklist item should belong to the higher-priority asset
    assert wl[0]["asset_id"] == hi["id"]


def test_coverage_summary_overall(store):
    ep = _endpoint(store)
    store.record_check("c", ep["id"], "xss", "tested", note="ok")
    summ = store.coverage_summary("c")
    assert summ["total_checks"] >= len(applicable_checks("endpoint"))
    assert 0 < summ["overall_pct"] < 1
    assert summ["least_covered"]


def test_grounding_flags_finding_without_evidence(store):
    store.submit_observation("c", "finding",
                             {"target": "api.example.com", "title": "guessed bug", "severity": "high"})
    gaps = store.get_gaps("c", scope_status=None)
    assert any("guessed bug" in k for k in gaps["claimed_without_evidence"])


def test_human_reject_removes_from_priorities(store):
    bad = store.submit_observation("c", "endpoint",
                                   {"host": "api.example.com", "method": "POST", "path": "/admin/login"})
    assert score_node(store.get_asset("c", bad["id"]))["score"] > 0
    store.review("c", bad["id"], "reject", reviewer="me", note="false positive")
    reviewed = store.get_asset("c", bad["id"])
    assert score_node(reviewed)["score"] == 0
    assert reviewed["confidence"] < 0.2
    assert bad["id"] not in {p["id"] for p in store.get_priorities("c")}


def test_human_confirm_locks_confidence(store):
    ep = _endpoint(store)
    store.review("c", ep["id"], "confirm", reviewer="me")
    n = store.get_asset("c", ep["id"])
    assert n["confidence"] >= 0.95 and n["review"]["verdict"] == "confirm"


def test_human_edit_wins_over_ai(store):
    ep = _endpoint(store)
    store.edit_asset("c", ep["id"], {"note": "manually corrected", "owner": "payments-team"})
    n = store.get_asset("c", ep["id"])
    assert n["attributes"]["owner"] == "payments-team"
    assert n["attributes"]["_edited_by"] == "analyst"


def test_invalid_verdict_rejected(store):
    ep = _endpoint(store)
    with pytest.raises(GraphError):
        store.review("c", ep["id"], "maybe")
