"""Attack-surface signal scoring + playbook hints.

This is baked-in bug-hunter / cyber methodology, not fabricated vulnerability data.
It ranks assets by how interesting they are to investigate, and suggests the *next
authorized check* a hunter would run — it never claims a bug exists. Everything here
is a prioritization heuristic; proof still comes from evidence on a finding node.
"""
from __future__ import annotations

import re

from recongraph.core.schema import NodeType

# path/name tokens that mark high-value surface
_AUTH_TOKENS = ("auth", "login", "logout", "token", "session", "oauth", "saml", "sso",
                "password", "reset", "mfa", "otp", "jwt", "apikey", "api-key")
_ADMIN_TOKENS = ("admin", "internal", "debug", "console", "manage", "backend", "root",
                 "superuser", "dashboard", "actuator", "swagger", "graphql", "metrics")
_SENSITIVE_SUBDOMAIN = ("dev", "staging", "stage", "test", "qa", "uat", "preprod", "internal",
                        "admin", "api", "vpn", "git", "jenkins", "jira", "corp", "beta")
# parameter-name → candidate vuln class (methodology tag only)
_PARAM_CLASSES = {
    "idor": ("id", "uid", "user_id", "userid", "account", "account_id", "order", "order_id",
             "doc", "file_id", "object", "pid", "number", "num", "key"),
    "ssrf": ("url", "uri", "dest", "destination", "redirect_uri", "callback", "webhook",
             "proxy", "fetch", "load", "site", "host", "target", "feed", "image_url"),
    "open-redirect": ("redirect", "return", "returnurl", "return_url", "next", "url", "goto",
                      "continue", "redirect_url", "r", "u"),
    "lfi-path-traversal": ("file", "path", "template", "page", "doc", "folder", "download",
                           "filename", "dir", "include", "read"),
    "sqli": ("q", "query", "search", "filter", "sort", "order", "where", "id", "category"),
    "ssti-xss": ("name", "message", "comment", "title", "content", "q", "search", "lang"),
}
_RISKY_PORTS = {21, 22, 23, 25, 139, 445, 1433, 1521, 2049, 2375, 3306, 3389, 5432, 5984,
                6379, 8080, 8443, 9200, 9300, 11211, 27017}


def _tok(s: str) -> str:
    return (s or "").lower()


def score_node(node: dict) -> dict:
    """Return {'score': 0-100, 'tags': [...], 'reasons': [...]} for an asset dict."""
    t = node.get("type")
    key = _tok(node.get("key"))
    attrs = node.get("attributes") or {}
    score = 0
    tags: list[str] = []
    reasons: list[str] = []

    # human curation overrides the model
    review = attrs.get("_review") or {}
    if review.get("verdict") == "reject":
        return {"score": 0, "tags": ["rejected"],
                "reasons": [f"rejected by {review.get('by', 'analyst')} — false positive"]}

    def add(pts: int, tag: str | None, why: str):
        nonlocal score
        score += pts
        if tag and tag not in tags:
            tags.append(tag)
        reasons.append(why)

    if t in (NodeType.ENDPOINT.value, NodeType.API.value):
        add(20, "endpoint", "application route")
        if any(w in key for w in _AUTH_TOKENS):
            add(30, "auth-surface", "auth-related path")
        if any(w in key for w in _ADMIN_TOKENS):
            add(28, "admin-surface", "admin/debug/management path")
        if t == NodeType.API.value or "/api" in key or "graphql" in key:
            add(14, "api", "API surface (often weaker authz)")
        method = _tok(attrs.get("method"))
        if method in ("post", "put", "delete", "patch"):
            add(10, "state-changing", f"{method.upper()} — state-changing")

    elif t == NodeType.PARAMETER.value:
        add(8, "parameter", "request parameter")
        name = _tok(attrs.get("name") or key.split(":")[-1])
        for cls, names in _PARAM_CLASSES.items():
            if name in names:
                add(22, cls, f"param '{name}' → {cls} candidate")
                break

    elif t == NodeType.SUBDOMAIN.value:
        add(6, "host", "host")
        label = key.split(".")[0]
        if label in _SENSITIVE_SUBDOMAIN:
            add(20, "sensitive-naming", f"'{label}' subdomain (non-prod/sensitive)")

    elif t == NodeType.SERVICE.value:
        add(10, "service", "exposed service")
        try:
            port = int(attrs.get("port"))
            if port in _RISKY_PORTS:
                add(22, "risky-port", f"port {port} commonly exploitable/exposed")
        except (TypeError, ValueError):
            pass

    elif t == NodeType.JSFILE.value:
        add(16, "js-intel", "JS bundle — rich source of routes/secrets")

    elif t == NodeType.TECHNOLOGY.value:
        add(8, "technology", "tech fingerprint")
        if attrs.get("version"):
            add(14, "version-known", "version known — check vendor advisories")

    elif t == NodeType.FINDING.value:
        sev = _tok(attrs.get("severity"))
        add({"critical": 60, "high": 45, "medium": 28, "low": 12}.get(sev, 20),
            f"finding-{sev or 'info'}", f"reported finding ({sev or 'info'})")

    elif t == NodeType.WEBAPP.value:
        add(12, "webapp", "web application entry point")

    # modifiers
    if node.get("scope_status") == "out_of_scope":
        # out of scope is never worth a hunter's time — hard-floor to zero
        return {"score": 0, "tags": tags, "reasons": reasons + ["out of scope — not testable"]}
    if node.get("scope_status") == "in_scope":
        add(8, None, "in authorized scope")
    if node.get("is_hypothesis"):
        score = int(score * 0.7)
        reasons.append("unverified — confidence-discounted")
    if review.get("verdict") == "confirm":
        add(6, "analyst-confirmed", f"confirmed by {review.get('by', 'analyst')}")

    return {"score": max(0, min(100, score)), "tags": tags, "reasons": reasons}


# methodology hints: tag -> list of next authorized checks (text only)
_PLAYBOOK = {
    "auth-surface": [
        "Map the auth flow; test for weak/sequential tokens and missing rotation.",
        "Check session fixation, logout invalidation, and JWT alg/signature handling.",
    ],
    "admin-surface": [
        "Probe for unauthenticated access and default credentials (within scope).",
        "If Swagger/GraphQL/actuator — enumerate exposed operations and introspection.",
    ],
    "api": ["Compare authz between roles; test object-level access on each resource id."],
    "idor": ["Swap the id to another user's object; test horizontal & vertical access."],
    "ssrf": ["Point the value at an in-scope canary; test internal/metadata reachability."],
    "open-redirect": ["Test absolute/protocol-relative/encoded redirect targets."],
    "lfi-path-traversal": ["Test traversal and null-byte/encoding variants within scope."],
    "sqli": ["Test error-based and boolean/time-based with safe, non-destructive payloads."],
    "ssti-xss": ["Test reflection contexts and template markers; confirm with a benign PoC."],
    "state-changing": ["Check CSRF protection and idempotency; confirm authz on the action."],
    "risky-port": ["Fingerprint the service version; check for known-exposed defaults."],
    "version-known": ["Look up the exact version against vendor advisories / NVD before testing."],
    "js-intel": ["Grep the bundle for endpoints, API keys, feature flags, and hidden params."],
    "sensitive-naming": ["Non-prod hosts often skip auth/WAF — re-test the same flows here."],
}


def playbook_for(tags: list[str]) -> list[dict]:
    out = []
    seen = set()
    for tag in tags:
        for hint in _PLAYBOOK.get(tag, []):
            if hint not in seen:
                seen.add(hint)
                out.append({"tag": tag, "check": hint})
    return out
