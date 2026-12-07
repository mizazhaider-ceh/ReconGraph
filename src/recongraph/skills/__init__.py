"""ReconGraph Skills — reusable, discoverable instructions agents can load.

Skills are framework-agnostic markdown with YAML front matter. Any agent (Claude,
or another provider) can list them, read when/why to use them, and follow them
through the standard graph.* tools. The headline skill is `always-update-graph`:
it tells an agent to submit every discovery to ReconGraph as it recons.
"""
from __future__ import annotations

from pathlib import Path

SKILLS_DIR = Path(__file__).parent


def _parse_front_matter(text: str) -> tuple[dict, str]:
    meta: dict = {}
    body = text
    if text.startswith("---"):
        _, _, rest = text.partition("---")
        fm, _, body = rest.partition("---")
        for line in fm.strip().splitlines():
            if ":" in line:
                k, _, v = line.partition(":")
                meta[k.strip()] = v.strip()
    return meta, body.strip()


def list_skills() -> list[dict]:
    """Return all available skills with name, description and version."""
    out = []
    for path in sorted(SKILLS_DIR.glob("*.md")):
        meta, _ = _parse_front_matter(path.read_text(encoding="utf-8"))
        out.append({
            "name": meta.get("name", path.stem),
            "description": meta.get("description", ""),
            "version": meta.get("version", "1.0"),
            "file": path.name,
        })
    return out


def load_skill(name: str) -> dict:
    """Load one skill's full instructions by name."""
    for path in SKILLS_DIR.glob("*.md"):
        meta, body = _parse_front_matter(path.read_text(encoding="utf-8"))
        if meta.get("name", path.stem) == name or path.stem == name:
            return {"name": meta.get("name", path.stem), "meta": meta, "instructions": body}
    raise KeyError(f"unknown skill: {name!r}")
