---
name: scope-awareness
description: Check authorization boundaries before proposing or taking any action against a target. Discovery is allowed; testing is gated.
version: 1.0
permissions: get_scope, get_asset
---

# Scope Awareness

A shared graph is only safe if every agent respects authorization. **Discovering** an
asset (knowing it exists) is always fine. **Testing** it is gated by scope.

## Before acting

1. Call `graph.get_scope()` to read the project's authorization rules.
2. Look up the asset with `graph.get_asset(...)` and read its `scope_status`:
   - `in_scope` → within an authorized `in` rule; testing permitted within the stated
     methods and rate budget.
   - `out_of_scope` → explicitly excluded; **do not test**. Report and stop.
   - `unknown` → not adjudicated. **Do not test.** You may submit it as a discovery so
     an operator can decide; you may not authorize it yourself.

## Hard rules

- An agent can **never** expand scope. Finding a new domain does not make it testable.
- Explicit `out` rules always win over `in` rules.
- Respect `methods`, `rate_budget` and any stop conditions in the scope rules.
- When unsure, treat the asset as `unknown` and escalate rather than act.
