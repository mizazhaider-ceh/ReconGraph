"""The ReconGraph ontology: node types, relationship types, and shared enums.

These are first-class, versioned vocabulary. Agents and tools MUST speak in these
terms so the graph stays consistent across every agent and AI provider.
"""
from __future__ import annotations

from enum import Enum

SCHEMA_VERSION = "1.0"


class NodeType(str, Enum):
    DOMAIN = "domain"              # root / registered domains
    SUBDOMAIN = "subdomain"        # discovered hostnames
    IP = "ip"                      # resolved infrastructure
    SERVICE = "service"            # exposed network service (host:port/proto)
    WEBAPP = "webapp"              # identified web application
    ENDPOINT = "endpoint"          # application route / API path
    API = "api"                    # REST / GraphQL interface
    PARAMETER = "parameter"        # request parameter
    JSFILE = "jsfile"              # frontend JavaScript intelligence source
    TECHNOLOGY = "technology"      # framework / software
    CERTIFICATE = "certificate"    # TLS certificate intelligence
    REPOSITORY = "repository"      # publicly associated source repo
    FINDING = "finding"            # reported security observation
    EVIDENCE = "evidence"          # supporting technical artifact (also stored separately)
    AGENT = "agent"                # agent responsible for observations
    TASK = "task"                  # investigation / discovery activity


class RelationType(str, Enum):
    RESOLVES_TO = "RESOLVES_TO"            # subdomain -> ip
    HOSTS = "HOSTS"                        # ip/service -> webapp
    CONTAINS_ENDPOINT = "CONTAINS_ENDPOINT"  # webapp/api -> endpoint
    REFERENCES = "REFERENCES"              # jsfile -> endpoint/api
    USES_TECHNOLOGY = "USES_TECHNOLOGY"    # webapp -> technology
    DISCOVERED_FROM = "DISCOVERED_FROM"    # node -> source node (e.g. endpoint from jsfile)
    AUTHENTICATES_WITH = "AUTHENTICATES_WITH"  # endpoint -> api (auth service)
    RELATED_TO = "RELATED_TO"              # generic association
    SUPPORTED_BY = "SUPPORTED_BY"          # node/edge -> evidence
    OBSERVED_BY = "OBSERVED_BY"            # node -> agent
    CHANGED_FROM = "CHANGED_FROM"          # node -> prior version node
    HAS_PARAMETER = "HAS_PARAMETER"        # endpoint -> parameter
    PRESENTS_CERT = "PRESENTS_CERT"        # service -> certificate
    BELONGS_TO = "BELONGS_TO"              # subdomain -> domain


# Which (source_type -> target_type) pairs each relation sensibly connects.
# Used for soft validation; unknown pairs are allowed but flagged low-confidence.
RELATION_DOMAINS: dict[RelationType, list[tuple[NodeType, NodeType]]] = {
    RelationType.RESOLVES_TO: [(NodeType.SUBDOMAIN, NodeType.IP), (NodeType.DOMAIN, NodeType.IP)],
    RelationType.BELONGS_TO: [(NodeType.SUBDOMAIN, NodeType.DOMAIN)],
    RelationType.HOSTS: [(NodeType.IP, NodeType.WEBAPP), (NodeType.SERVICE, NodeType.WEBAPP)],
    RelationType.PRESENTS_CERT: [(NodeType.SERVICE, NodeType.CERTIFICATE)],
    RelationType.CONTAINS_ENDPOINT: [
        (NodeType.WEBAPP, NodeType.ENDPOINT),
        (NodeType.API, NodeType.ENDPOINT),
    ],
    RelationType.HAS_PARAMETER: [(NodeType.ENDPOINT, NodeType.PARAMETER)],
    RelationType.REFERENCES: [
        (NodeType.JSFILE, NodeType.ENDPOINT),
        (NodeType.JSFILE, NodeType.API),
    ],
    RelationType.USES_TECHNOLOGY: [
        (NodeType.WEBAPP, NodeType.TECHNOLOGY),
        (NodeType.API, NodeType.TECHNOLOGY),
    ],
    RelationType.AUTHENTICATES_WITH: [(NodeType.ENDPOINT, NodeType.API)],
}


class Confidence:
    """Confidence is a float in [0, 1]. These are conventional landmarks."""

    HYPOTHESIS = 0.3     # speculation / inference, unverified
    REPORTED = 0.6       # a tool/agent reported it, single source
    CORROBORATED = 0.8   # multiple independent observations
    CONFIRMED = 0.95     # directly verified with captured evidence

    @staticmethod
    def clamp(value: float) -> float:
        return max(0.0, min(1.0, float(value)))

    @staticmethod
    def combine(existing: float, incoming: float) -> float:
        """Noisy-OR: independent observations reinforce each other without exceeding 1."""
        e, i = Confidence.clamp(existing), Confidence.clamp(incoming)
        return Confidence.clamp(1.0 - (1.0 - e) * (1.0 - i))


class ScopeStatus(str, Enum):
    IN_SCOPE = "in_scope"          # inside an authorized target
    OUT_OF_SCOPE = "out_of_scope"  # explicitly excluded or outside authorization
    UNKNOWN = "unknown"            # not yet adjudicated against scope rules


class ObservationStatus(str, Enum):
    PENDING = "pending"        # submitted, not yet reconciled
    MERGED = "merged"          # reconciled into a trusted node/edge
    CONFLICT = "conflict"      # contradicts a trusted record; held for resolution
    REJECTED = "rejected"      # failed validation / scope


def node_types() -> list[str]:
    return [t.value for t in NodeType]


def relation_types() -> list[str]:
    return [r.value for r in RelationType]
