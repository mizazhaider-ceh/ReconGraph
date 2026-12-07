"""SQLAlchemy ORM — a property graph over relational storage.

Design: generic `nodes` + `edges` tables with JSON attribute bags. This keeps the
graph interface database-independent (SQLite for dev, PostgreSQL + JSONB for prod)
and defers a dedicated graph database until measured workloads justify it.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    JSON,
    DateTime,
    Float,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def _uuid() -> str:
    return uuid.uuid4().hex


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Project(Base):
    """Multi-project isolation: every record belongs to exactly one project."""

    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    name: Mapped[str] = mapped_column(String(255), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Node(Base):
    __tablename__ = "nodes"
    __table_args__ = (
        UniqueConstraint("project_id", "type", "key", name="uq_node_identity"),
        Index("ix_node_project_type", "project_id", "type"),
        Index("ix_node_last_seen", "last_seen"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    type: Mapped[str] = mapped_column(String(32))
    key: Mapped[str] = mapped_column(String(512))          # canonical identity key
    label: Mapped[str] = mapped_column(String(512), default="")
    attributes: Mapped[dict] = mapped_column(JSON, default=dict)

    confidence: Mapped[float] = mapped_column(Float, default=0.6)
    scope_status: Mapped[str] = mapped_column(String(16), default="unknown")
    observation_count: Mapped[int] = mapped_column(default=0)

    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )

    evidence: Mapped[list["Evidence"]] = relationship(
        back_populates="node", cascade="all, delete-orphan"
    )


class Edge(Base):
    __tablename__ = "edges"
    __table_args__ = (
        UniqueConstraint(
            "project_id", "source_id", "relation", "target_id", name="uq_edge_identity"
        ),
        Index("ix_edge_source", "source_id"),
        Index("ix_edge_target", "target_id"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    source_id: Mapped[str] = mapped_column(ForeignKey("nodes.id"))
    relation: Mapped[str] = mapped_column(String(32))
    target_id: Mapped[str] = mapped_column(ForeignKey("nodes.id"))
    attributes: Mapped[dict] = mapped_column(JSON, default=dict)
    confidence: Mapped[float] = mapped_column(Float, default=0.6)
    observation_count: Mapped[int] = mapped_column(default=0)

    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Observation(Base):
    """Raw agent submission BEFORE reconciliation. Agents never write trusted
    records directly — they submit observations that the graph validates and merges."""

    __tablename__ = "observations"
    __table_args__ = (Index("ix_obs_project_created", "project_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    kind: Mapped[str] = mapped_column(String(16))          # "node" | "edge"
    payload: Mapped[dict] = mapped_column(JSON)
    confidence: Mapped[float] = mapped_column(Float, default=0.6)
    agent: Mapped[str] = mapped_column(String(128), default="unknown")
    tool: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="pending")
    resolved_node_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    resolved_edge_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    node_id: Mapped[str | None] = mapped_column(ForeignKey("nodes.id"), nullable=True)
    edge_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    kind: Mapped[str] = mapped_column(String(64))          # http_response | dns | tls | screenshot...
    uri: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    content: Mapped[str | None] = mapped_column(Text, nullable=True)
    sha256: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    agent: Mapped[str] = mapped_column(String(128), default="unknown")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    node: Mapped["Node"] = relationship(back_populates="evidence")


class Scope(Base):
    """Authorization boundaries. ScopeGuard reads these; agents can NEVER write them."""

    __tablename__ = "scopes"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    pattern: Mapped[str] = mapped_column(String(255))      # example.com | *.example.com | 10.0.0.0/8
    permission: Mapped[str] = mapped_column(String(8), default="in")  # "in" | "out"
    methods: Mapped[list] = mapped_column(JSON, default=list)          # allowed test methods
    rate_budget: Mapped[int | None] = mapped_column(nullable=True)     # requests / minute
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Coverage(Base):
    """Per-asset, per-check testing status — the anti-hallucination ledger.

    One row per (node, check). A check is 'done' only in a DONE_STATES status; a
    'tested' with no note/evidence is visibly weak. This is what stops an agent from
    silently skipping checks or claiming coverage it cannot show."""

    __tablename__ = "coverage"
    __table_args__ = (
        UniqueConstraint("project_id", "node_id", "check", name="uq_coverage"),
        Index("ix_coverage_node", "node_id"),
    )

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    node_id: Mapped[str] = mapped_column(ForeignKey("nodes.id"))
    check: Mapped[str] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="pending")
    agent: Mapped[str] = mapped_column(String(128), default="unknown")
    note: Mapped[str] = mapped_column(Text, default="")
    evidence_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )


class AuditLog(Base):
    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_project_created", "project_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_uuid)
    project_id: Mapped[str] = mapped_column(ForeignKey("projects.id"), index=True)
    agent: Mapped[str] = mapped_column(String(128), default="unknown")
    action: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(512), default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
