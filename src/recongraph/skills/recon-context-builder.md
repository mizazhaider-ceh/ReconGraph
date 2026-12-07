---
name: recon-context-builder
description: Prepare a small, focused intelligence package about a target for another agent, instead of dumping the whole graph.
version: 1.0
permissions: get_context, search, neighbors
---

# Recon Context Builder

Before any agent investigates a target, give it a focused package — not the entire
graph. This lowers token cost, avoids repeated work, and improves decisions.

## How

1. Call `graph.get_context(target=<id or type:key>, purpose="<task>")`.
2. The package contains: relevant assets (the target + its neighborhood), known
   technologies, existing evidence, previous work (observation history), explicit
   unknowns, and the authorization restrictions.
3. Hand ONLY that package to the investigating agent. If it needs more, it can call
   `graph.neighbors` / `graph.search` itself.

## Guidance

- Set `depth=1` for a tight package, `depth=2` when relationships matter (e.g. tracing
  an endpoint back through the JS file that referenced it).
- Always keep the `restrictions` block intact — it carries scope, permitted methods,
  rate budgets and stop conditions. An agent must not act outside them.
- Re-build the context (don't reuse a stale one) if `graph.get_changes` shows the
  target's neighborhood changed.
