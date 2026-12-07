"""The methodology catalog: what 'complete testing' means per asset type.

This is the backbone of the anti-hallucination / completeness system. Each asset
type has a fixed list of checks a thorough hunter is expected to run. The Coverage
Engine tracks the status of every one of these per asset, so an AI agent can never
silently test some and skip others — untested checks stay visible on the worklist,
and a 'passed' check without recorded evidence does not count.

A check is methodology, not a vulnerability claim. Status is recorded per asset:
  pending        not yet attempted
  tested         attempted, nothing found (requires a note/evidence to be trusted)
  vulnerable     issue found (should have a finding node + evidence)
  not_applicable this check does not apply to this asset
  skipped        deliberately skipped (out of scope / budget) with a reason
"""
from __future__ import annotations

from recongraph.core.schema import NodeType

# check_id -> (title, vuln_class / purpose)
CHECK_INFO: dict[str, tuple[str, str]] = {
    # subdomain / host
    "dns-resolution": ("Resolve DNS records", "recon"),
    "subdomain-takeover": ("Dangling CNAME / takeover", "takeover"),
    "tls-config": ("TLS/cert configuration", "crypto"),
    "open-ports": ("Port & service exposure", "recon"),
    "http-probe": ("Live HTTP fingerprint", "recon"),
    "vhost-fuzzing": ("Virtual-host / routing fuzz", "recon"),
    # ip / service
    "port-scan": ("Full port scan", "recon"),
    "reverse-dns": ("Reverse DNS / ASN", "recon"),
    "version-fingerprint": ("Service version fingerprint", "recon"),
    "default-creds": ("Default / weak credentials", "auth"),
    "known-cves": ("Known-CVE exposure for version", "cve"),
    # webapp / api
    "tech-fingerprint": ("Technology fingerprint", "recon"),
    "security-headers": ("Security headers", "hardening"),
    "auth-mechanism": ("Authentication mechanism review", "auth"),
    "cors": ("CORS misconfiguration", "cors"),
    "dir-enumeration": ("Content / directory discovery", "recon"),
    "graphql-introspection": ("GraphQL introspection exposed", "api"),
    # endpoint / api operation
    "authn-required": ("Authentication required?", "auth"),
    "authz-idor": ("Object-level authz / IDOR (BOLA)", "idor"),
    "authz-function": ("Function-level authz (BFLA)", "authz"),
    "injection-sqli": ("SQL / NoSQL injection", "injection"),
    "injection-cmd": ("Command / template injection", "injection"),
    "xss": ("Cross-site scripting", "xss"),
    "ssrf": ("Server-side request forgery", "ssrf"),
    "open-redirect": ("Open redirect", "redirect"),
    "path-traversal": ("Path traversal / LFI", "lfi"),
    "rate-limiting": ("Rate limiting / brute-force", "hardening"),
    "csrf": ("CSRF protection", "csrf"),
    "mass-assignment": ("Mass assignment", "logic"),
    "method-tampering": ("HTTP method tampering", "logic"),
    "business-logic": ("Business-logic abuse", "logic"),
    # parameter
    "param-injection": ("Injection via this parameter", "injection"),
    "param-reflection": ("Reflection / XSS via this parameter", "xss"),
    # jsfile
    "secret-scan": ("Secrets / API keys in source", "secrets"),
    "endpoint-extraction": ("Extract endpoints from bundle", "recon"),
    "source-map": ("Source map exposure", "info-leak"),
    "dependency-cves": ("Vulnerable JS dependencies", "cve"),
    # repository
    "repo-secret-scan": ("Secrets in repo history", "secrets"),
    "repo-sensitive-files": ("Sensitive files committed", "info-leak"),
}

APPLICABLE: dict[str, list[str]] = {
    NodeType.SUBDOMAIN.value: ["dns-resolution", "subdomain-takeover", "tls-config",
                               "open-ports", "http-probe", "vhost-fuzzing"],
    NodeType.DOMAIN.value: ["dns-resolution", "open-ports", "http-probe"],
    NodeType.IP.value: ["port-scan", "reverse-dns", "tls-config"],
    NodeType.SERVICE.value: ["version-fingerprint", "default-creds", "known-cves", "tls-config"],
    NodeType.WEBAPP.value: ["tech-fingerprint", "security-headers", "auth-mechanism", "cors",
                            "dir-enumeration", "known-cves"],
    NodeType.API.value: ["auth-mechanism", "graphql-introspection", "cors", "security-headers",
                         "authz-function", "rate-limiting"],
    NodeType.ENDPOINT.value: ["authn-required", "authz-idor", "authz-function", "injection-sqli",
                              "injection-cmd", "xss", "ssrf", "open-redirect", "path-traversal",
                              "rate-limiting", "csrf", "mass-assignment", "method-tampering",
                              "business-logic"],
    NodeType.PARAMETER.value: ["param-injection", "param-reflection", "ssrf", "open-redirect",
                               "path-traversal"],
    NodeType.JSFILE.value: ["secret-scan", "endpoint-extraction", "source-map", "dependency-cves"],
    NodeType.REPOSITORY.value: ["repo-secret-scan", "repo-sensitive-files"],
}

DONE_STATES = {"tested", "vulnerable", "not_applicable", "skipped"}
VALID_STATES = {"pending"} | DONE_STATES


def applicable_checks(node_type: str) -> list[str]:
    return list(APPLICABLE.get(node_type, []))


def check_info(check_id: str) -> dict:
    title, cls = CHECK_INFO.get(check_id, (check_id, "custom"))
    return {"check": check_id, "title": title, "class": cls}


def catalog() -> dict:
    return {
        "states": sorted(VALID_STATES),
        "by_type": {t: [check_info(c) for c in cs] for t, cs in APPLICABLE.items()},
    }
