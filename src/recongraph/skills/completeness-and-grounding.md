---
name: completeness-and-grounding
description: Stop skipping checks and stop hallucinating. Work the coverage worklist to completion, and never claim a result you cannot show evidence for.
version: 1.0
permissions: get_coverage, record_check, get_worklist, link_evidence, submit_observation
grounding: required
---

# Completeness and Grounding

Two failures make an AI agent useless for security work: **skipping** (testing some
endpoints/checks and silently missing others) and **hallucinating** (claiming a check
passed or a bug exists without proof). ReconGraph is built to make both impossible if
you follow this skill.

## Rule 1 — Cover everything. No silent gaps.

Every asset has a fixed checklist (see the methodology catalog). You are not done with
an asset until every applicable check has a recorded status.

1. Before testing an asset: `graph.get_coverage(asset_id)` — see which checks are
   `pending`, `done`, or `not_applicable`. Do the pending ones.
2. To plan across the whole target: `graph.get_worklist()` — this is every untested
   check, ranked by priority. **If a check is on this list, you have NOT done it.**
   Work the list top-down until it is empty or every remaining item is out of scope.
3. After each check: `graph.record_check(asset_id, check, status, ...)`. Statuses:
   `tested` (did it, nothing found), `vulnerable` (found an issue → also create a
   `finding` with evidence), `not_applicable` (say why in the note), `skipped`
   (out of scope / budget → say why).
4. Never report "testing complete" while `graph.coverage_summary()` shows pending
   checks on in-scope assets. Completeness is measured, not asserted.

## Rule 2 — Ground every claim. No evidence, no claim.

- A `tested` or `vulnerable` result MUST carry a `note` or `evidence`. A check marked
  done with neither is visibly ungrounded and will be treated as unproven.
- A `finding` MUST have evidence attached (`graph.link_evidence` or the `evidence`
  field). `graph.get_gaps()` lists `claimed_without_evidence` — findings with no proof.
  Treat anything there as a hallucination to fix or retract, not a result.
- Confidence is honest: `0.3` inferred, `0.6` one source, `0.8` corroborated,
  `0.95` directly verified with captured evidence. Do not inflate.
- If you did not actually observe it, do not submit it. Recall is a hypothesis
  (confidence `0.3`), never evidence.

## Rule 3 — Let humans correct you.

Senior/human reviewers will `confirm`, `reject` or `flag` your observations. A rejected
asset drops out of priorities. Do not re-submit rejected items as new discoveries; read
the `_review` note and move on.

## The loop

```
worklist = graph.get_worklist()
for item in worklist:                      # ranked, nothing skipped
    cov = graph.get_coverage(item.asset_id)
    run the check within scope and rate budget
    graph.record_check(item.asset_id, item.check, status, note=..., evidence=...)
    if vulnerable: submit a finding WITH evidence
# done only when the worklist is empty / remaining items are out of scope
assert not any pending in graph.coverage_summary()
```

This is what turns a scattershot agent into a methodical expert: measured coverage,
grounded claims, human-correctable. See also `always-update-graph` and `scope-awareness`.
