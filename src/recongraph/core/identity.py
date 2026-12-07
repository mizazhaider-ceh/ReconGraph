"""Asset identity: normalize observations into stable dedup keys.

The identity key is the single source of truth for "is this the same asset?".
Two observations with the same (project, type, key) are the SAME node — this is
what stops five agents creating five copies of api.example.com.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from recongraph.core.schema import NodeType


def _norm_host(value: str) -> str:
    v = value.strip().lower().rstrip(".")
    # strip a scheme/path if a URL was passed where a host was expected
    if "://" in v:
        v = urlsplit(v).hostname or v
    if v.startswith("*."):  # wildcard cert / dns
        v = v[2:]
    return v


def _norm_ip(value: str) -> str:
    return str(ipaddress.ip_address(value.strip()))


def _norm_path(path: str) -> str:
    p = path.strip()
    if "://" in p:
        p = urlsplit(p).path or "/"
    if not p.startswith("/"):
        p = "/" + p
    # collapse duplicate slashes, drop trailing slash (except root)
    p = re.sub(r"/{2,}", "/", p)
    if len(p) > 1:
        p = p.rstrip("/")
    return p or "/"


def identity_key(node_type: NodeType, attrs: dict) -> str:
    """Return the canonical dedup key for a node of the given type.

    Raises ValueError if the attributes lack what the type needs to be identified.
    """
    a = attrs or {}

    if node_type in (NodeType.DOMAIN, NodeType.SUBDOMAIN):
        host = a.get("host") or a.get("name") or a.get("value")
        if not host:
            raise ValueError(f"{node_type.value} requires 'host'")
        return _norm_host(host)

    if node_type == NodeType.IP:
        ip = a.get("ip") or a.get("address") or a.get("value")
        if not ip:
            raise ValueError("ip requires 'ip'")
        return _norm_ip(ip)

    if node_type == NodeType.SERVICE:
        host = _norm_host(a.get("host") or a.get("ip") or "")
        port = a.get("port")
        proto = (a.get("proto") or a.get("protocol") or "tcp").lower()
        if not host or port is None:
            raise ValueError("service requires 'host'/'ip' and 'port'")
        return f"{host}:{int(port)}/{proto}"

    if node_type == NodeType.WEBAPP:
        base = a.get("base_url") or a.get("url")
        if not base:
            host = a.get("host")
            if not host:
                raise ValueError("webapp requires 'base_url' or 'host'")
            base = f"https://{host}"
        s = urlsplit(base if "://" in base else f"https://{base}")
        host = _norm_host(s.hostname or base)
        scheme = (s.scheme or "https").lower()
        port = f":{s.port}" if s.port else ""
        return f"{scheme}://{host}{port}"

    if node_type in (NodeType.ENDPOINT, NodeType.API):
        method = (a.get("method") or "ANY").upper()
        # anchor an endpoint to its host/app so /login on two apps are distinct
        host = _norm_host(a.get("host") or a.get("app") or a.get("base_url") or "")
        path = _norm_path(a.get("path") or a.get("route") or a.get("url") or "/")
        prefix = f"{host}" if host else ""
        return f"{method} {prefix}{path}"

    if node_type == NodeType.PARAMETER:
        name = a.get("name")
        loc = (a.get("location") or a.get("in") or "query").lower()
        endpoint = a.get("endpoint") or ""
        if not name:
            raise ValueError("parameter requires 'name'")
        return f"{endpoint}#{loc}:{name}"

    if node_type == NodeType.JSFILE:
        url = a.get("url") or a.get("path")
        if not url:
            raise ValueError("jsfile requires 'url'")
        s = urlsplit(url if "://" in url else f"https://{url}")
        return f"{_norm_host(s.hostname or '')}{_norm_path(s.path or '/')}"

    if node_type == NodeType.TECHNOLOGY:
        name = (a.get("name") or a.get("product") or "").strip().lower()
        version = (a.get("version") or "").strip().lower()
        if not name:
            raise ValueError("technology requires 'name'")
        return f"{name}@{version}" if version else name

    if node_type == NodeType.CERTIFICATE:
        fp = a.get("sha256") or a.get("fingerprint") or a.get("serial")
        if not fp:
            raise ValueError("certificate requires 'sha256'/'fingerprint'/'serial'")
        return str(fp).lower().replace(":", "")

    if node_type == NodeType.REPOSITORY:
        url = a.get("url") or a.get("repo")
        if not url:
            raise ValueError("repository requires 'url'")
        return url.strip().lower().removesuffix(".git").rstrip("/")

    if node_type == NodeType.FINDING:
        key = a.get("key") or a.get("title")
        target = a.get("target") or ""
        if not key:
            raise ValueError("finding requires 'key' or 'title'")
        return f"{target}:{key.strip().lower()}"

    if node_type == NodeType.AGENT:
        name = a.get("name")
        if not name:
            raise ValueError("agent requires 'name'")
        return name.strip().lower()

    if node_type == NodeType.TASK:
        key = a.get("key") or a.get("id") or a.get("purpose")
        if not key:
            raise ValueError("task requires 'key'/'id'/'purpose'")
        return str(key).strip().lower()

    # Fallback: hash-free stable key from a 'value' attribute.
    value = a.get("value") or a.get("name")
    if not value:
        raise ValueError(f"cannot derive identity key for {node_type.value}")
    return str(value).strip().lower()


def host_of(node_type: NodeType, attrs: dict, key: str) -> str | None:
    """Best-effort host extraction for scope adjudication."""
    a = attrs or {}
    if node_type in (NodeType.DOMAIN, NodeType.SUBDOMAIN):
        return key
    for field in ("host", "base_url", "url", "app"):
        if a.get(field):
            return _norm_host(a[field])
    return None
