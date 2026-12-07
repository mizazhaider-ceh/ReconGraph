"""ReconGraph CLI — operator & developer command line.

    recongraph status --project acme
    recongraph scope add '*.example.com' --project acme
    recongraph discover subdomain host=api.example.com --project acme
    recongraph assets list --type subdomain --project acme
    recongraph graph neighbors <id> --project acme
    recongraph context build subdomain:api.example.com --project acme
    recongraph gaps --project acme
    recongraph skills list
    recongraph mcp            # run the MCP server
"""
from __future__ import annotations

import json
import os

try:
    import typer
except ImportError:  # pragma: no cover
    raise SystemExit("CLI needs typer: pip install 'recongraph[cli]'")

from recongraph.core.graph import GraphError, GraphStore
from recongraph.context.builder import ContextBuilder
from recongraph.skills import list_skills

app = typer.Typer(no_args_is_help=True, add_completion=False, help="ReconGraph CLI")
scope_app = typer.Typer(help="Authorization scope (operator only)")
assets_app = typer.Typer(help="Asset inventory")
graph_app = typer.Typer(help="Graph traversal")
context_app = typer.Typer(help="Agent context packages")
skills_app = typer.Typer(help="ReconGraph agent skills")
app.add_typer(scope_app, name="scope")
app.add_typer(assets_app, name="assets")
app.add_typer(graph_app, name="graph")
app.add_typer(context_app, name="context")
app.add_typer(skills_app, name="skills")


def _store() -> GraphStore:
    return GraphStore()


def _project(project: str) -> str:
    return project or os.environ.get("RECONGRAPH_PROJECT", "default")


def _out(data) -> None:
    typer.echo(json.dumps(data, indent=2, default=str))


def _kv(pairs: list[str]) -> dict:
    out: dict = {}
    for p in pairs:
        if "=" not in p:
            raise typer.BadParameter(f"expected key=value, got {p!r}")
        k, _, v = p.partition("=")
        out[k] = v
    return out


@app.command()
def status(project: str = typer.Option("", "--project", "-p")):
    """Show project graph statistics."""
    s = _store()
    p = _project(project)
    s.ensure_project(p)
    _out({"project": p, **s.stats(p)})


@scope_app.command("add")
def scope_add(pattern: str, permission: str = "in", project: str = typer.Option("", "--project", "-p")):
    s = _store(); p = _project(project); s.ensure_project(p)
    _out(s.add_scope(p, pattern, permission))


@scope_app.command("list")
def scope_list(project: str = typer.Option("", "--project", "-p")):
    s = _store(); p = _project(project); s.ensure_project(p)
    _out(s.get_scope(p))


@app.command()
def discover(
    node_type: str,
    attrs: list[str] = typer.Argument(None, help="key=value pairs"),
    confidence: float = typer.Option(0.6, "--confidence", "-c"),
    agent: str = typer.Option("cli", "--agent", "-a"),
    project: str = typer.Option("", "--project", "-p"),
):
    """Submit a discovery, e.g. `discover subdomain host=api.example.com`."""
    s = _store(); p = _project(project); s.ensure_project(p)
    try:
        _out(s.submit_observation(p, node_type, _kv(attrs or []), confidence=confidence, agent=agent))
    except GraphError as e:
        raise typer.BadParameter(str(e))


@assets_app.command("list")
def assets_list(
    type: str = typer.Option("", "--type", "-t"),
    query: str = typer.Option("", "--query", "-q"),
    limit: int = 50,
    project: str = typer.Option("", "--project", "-p"),
):
    s = _store(); p = _project(project); s.ensure_project(p)
    _out(s.search(p, query, node_type=type or None, limit=limit))


@graph_app.command("neighbors")
def graph_neighbors(asset_id: str, project: str = typer.Option("", "--project", "-p")):
    s = _store(); p = _project(project); s.ensure_project(p)
    _out(s.neighbors(p, asset_id))


@app.command()
def gaps(project: str = typer.Option("", "--project", "-p")):
    """Knowledge-gap detection."""
    s = _store(); p = _project(project); s.ensure_project(p)
    _out(s.get_gaps(p))


@context_app.command("build")
def context_build(
    target: str,
    purpose: str = typer.Option("authorized_security_research", "--purpose"),
    depth: int = 1,
    project: str = typer.Option("", "--project", "-p"),
):
    s = _store(); p = _project(project); s.ensure_project(p)
    _out(ContextBuilder(s).build(p, target, purpose=purpose, depth=depth))


@skills_app.command("list")
def skills_list():
    _out(list_skills())


@app.command()
def ingest(
    tool: str = typer.Argument(..., help="subfinder|dnsx|httpx|katana|urls|nuclei|hosts"),
    file: str = typer.Argument(None, help="file to read; omit to read stdin"),
    agent: str = typer.Option("", "--agent", "-a"),
    project: str = typer.Option("", "--project", "-p"),
):
    """Ingest recon tool output (file or stdin) into the graph."""
    import sys as _sys
    from recongraph.ingest import ingest as _ingest
    s = _store(); p = _project(project); s.ensure_project(p)
    text = Path(file).read_text() if file else _sys.stdin.read()
    try:
        _out(_ingest(s, p, tool, text, agent or None))
    except ValueError as e:
        raise typer.BadParameter(str(e))


@app.command()
def priorities(limit: int = 25, project: str = typer.Option("", "--project", "-p")):
    """Rank assets by attack-surface interest for a bug hunter."""
    s = _store(); p = _project(project); s.ensure_project(p)
    _out(s.get_priorities(p, limit))


@app.command()
def playbook(asset_id: str, project: str = typer.Option("", "--project", "-p")):
    """Suggested next authorized checks for an asset."""
    s = _store(); p = _project(project); s.ensure_project(p)
    try:
        _out(s.get_playbook(p, asset_id))
    except GraphError as e:
        raise typer.BadParameter(str(e))


@app.command()
def path(source: str, target: str, project: str = typer.Option("", "--project", "-p")):
    """Shortest relationship chain between two assets."""
    from recongraph.core.query import find_path
    s = _store(); p = _project(project); s.ensure_project(p)
    _out(find_path(p, source, target))


@app.command()
def export(fmt: str = typer.Argument("json", help="json|graphml|csv"),
          project: str = typer.Option("", "--project", "-p")):
    """Export the graph (json|graphml|csv)."""
    from recongraph.core.query import export_graph
    s = _store(); p = _project(project); s.ensure_project(p)
    content, _ = export_graph(p, fmt)
    typer.echo(content)


@app.command()
def coverage(asset_id: str = typer.Argument(None), project: str = typer.Option("", "--project", "-p")):
    """Testing completeness: project summary, or one asset's checklist if an id is given."""
    s = _store(); p = _project(project); s.ensure_project(p)
    _out(s.get_coverage(p, asset_id) if asset_id else s.coverage_summary(p))


@app.command()
def worklist(limit: int = 50, project: str = typer.Option("", "--project", "-p")):
    """Everything still untested, ranked by priority (the anti-skip list)."""
    s = _store(); p = _project(project); s.ensure_project(p)
    _out(s.get_worklist(p, limit))


@app.command()
def check(
    asset_id: str, check: str, status: str,
    note: str = typer.Option("", "--note", "-n"),
    agent: str = typer.Option("cli", "--agent", "-a"),
    project: str = typer.Option("", "--project", "-p"),
):
    """Record a check result: pending|tested|vulnerable|not_applicable|skipped."""
    s = _store(); p = _project(project); s.ensure_project(p)
    try:
        _out(s.record_check(p, asset_id, check, status, agent=agent, note=note))
    except GraphError as e:
        raise typer.BadParameter(str(e))


@app.command()
def review(
    asset_id: str, verdict: str,
    note: str = typer.Option("", "--note", "-n"),
    reviewer: str = typer.Option("analyst", "--reviewer", "-r"),
    project: str = typer.Option("", "--project", "-p"),
):
    """Human review of an observation: confirm | reject | flag."""
    s = _store(); p = _project(project); s.ensure_project(p)
    try:
        _out(s.review(p, asset_id, verdict, reviewer=reviewer, note=note))
    except GraphError as e:
        raise typer.BadParameter(str(e))


@app.command()
def mcp():
    """Run the ReconGraph MCP server (stdio)."""
    from recongraph.mcp.server import main as mcp_main
    mcp_main()


if __name__ == "__main__":  # pragma: no cover
    app()
