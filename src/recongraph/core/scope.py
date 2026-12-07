"""Scope Guard — authorization-aware adjudication.

Critical rule: an agent discovering a new domain must NEVER expand authorized scope.
Agents cannot write scope records; only an operator defines them. The guard merely
LABELS discovered assets as in/out/unknown so downstream tools can refuse out-of-scope
testing. Discovery is always allowed (knowing a host exists is not testing it); acting
is gated elsewhere by reading scope_status.
"""
from __future__ import annotations

import fnmatch
import ipaddress

from recongraph.core.schema import ScopeStatus


def _host_matches(host: str, pattern: str) -> bool:
    host = host.lower().rstrip(".")
    pattern = pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith("." + base)
    if pattern == host:
        return True
    return fnmatch.fnmatch(host, pattern)


def _ip_in(host: str, pattern: str) -> bool:
    try:
        net = ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        return False
    try:
        return ipaddress.ip_address(host) in net
    except ValueError:
        return False


def adjudicate(host: str | None, scopes: list[dict]) -> ScopeStatus:
    """Decide a host's scope status. Explicit OUT always wins over IN."""
    if not host:
        return ScopeStatus.UNKNOWN
    matched_in = False
    for s in scopes:
        pattern = s["pattern"]
        hit = _host_matches(host, pattern) or _ip_in(host, pattern)
        if not hit:
            continue
        if s.get("permission", "in") == "out":
            return ScopeStatus.OUT_OF_SCOPE
        matched_in = True
    return ScopeStatus.IN_SCOPE if matched_in else ScopeStatus.UNKNOWN
