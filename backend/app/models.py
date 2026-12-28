"""NETRA relational schema. Every finding links to a case/capture and to evidence."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (JSON, Boolean, CheckConstraint, DateTime, Float, ForeignKey, Index, Integer,
                        String, Text, UniqueConstraint)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


DOMAIN_STATES = ["New", "Previously Reported", "Blacklisted", "Under Monitoring", "Previously Actioned",
                 "Whitelisted or Benign"]
BLACKLIST_STATES = ["Confirmed Blacklisted", "Reported", "Suspected", "Not Found", "Unknown"]


def _in(col: str, vals: list[str]) -> str:
    return f"{col} IN (" + ",".join("'" + v + "'" for v in vals) + ")"


class Role(Base):
    __tablename__ = "roles"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(40), unique=True)
    description: Mapped[str] = mapped_column(String(300), default="")


class Permission(Base):
    __tablename__ = "permissions"
    id: Mapped[int] = mapped_column(primary_key=True)
    role_id: Mapped[int] = mapped_column(ForeignKey("roles.id"))
    code: Mapped[str] = mapped_column(String(60))
    __table_args__ = (UniqueConstraint("role_id", "code"),)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(60), unique=True)
    display_name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(300))
    role: Mapped[str] = mapped_column(String(40))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class LoginAttempt(Base):
    """One failed login. Stored in the database so lockout survives restarts and is shared by workers."""
    __tablename__ = "login_attempts"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(60), index=True)
    failed_at: Mapped[float] = mapped_column(Float)  # Unix time, avoids SQLite/PostgreSQL timezone differences


class SessionToken(Base):
    __tablename__ = "sessions"
    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf_token: Mapped[str] = mapped_column(String(64))
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ComplaintImport(Base):
    __tablename__ = "complaint_imports"
    id: Mapped[int] = mapped_column(primary_key=True)
    filename: Mapped[str] = mapped_column(String(300))
    file_sha256: Mapped[str] = mapped_column(String(64))
    uploaded_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"))
    total_rows: Mapped[int] = mapped_column(Integer, default=0)
    new_rows: Mapped[int] = mapped_column(Integer, default=0)
    duplicate_rows: Mapped[int] = mapped_column(Integer, default=0)
    invalid_rows: Mapped[int] = mapped_column(Integer, default=0)
    column_map: Mapped[dict] = mapped_column(JSON, default=dict)
    issues: Mapped[list] = mapped_column(JSON, default=list)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Complaint(Base):
    __tablename__ = "complaints"
    id: Mapped[int] = mapped_column(primary_key=True)
    complaint_ref: Mapped[str] = mapped_column(String(80), unique=True)
    import_id: Mapped[int] = mapped_column(ForeignKey("complaint_imports.id"))
    row_number: Mapped[int] = mapped_column(Integer)
    original_record: Mapped[dict] = mapped_column(JSON)  # preserved untouched
    category: Mapped[str] = mapped_column(String(200), default="")
    narrative: Mapped[str] = mapped_column(Text, default="")
    suspect_details: Mapped[str] = mapped_column(Text, default="")
    row_hash: Mapped[str] = mapped_column(String(64))
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    extraction_state: Mapped[str] = mapped_column(String(30), default="PENDING")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    indicators: Mapped[list["Indicator"]] = relationship(back_populates="complaint", cascade="all, delete-orphan")


class LLMExtraction(Base):
    __tablename__ = "llm_extractions"
    id: Mapped[int] = mapped_column(primary_key=True)
    complaint_id: Mapped[int] = mapped_column(ForeignKey("complaints.id"))
    mode: Mapped[str] = mapped_column(String(40))  # LOCAL MODEL ACTIVE / DETERMINISTIC FALLBACK / MODEL UNAVAILABLE
    model: Mapped[str] = mapped_column(String(120), default="")
    prompt_sha256: Mapped[str] = mapped_column(String(64), default="")
    raw_response: Mapped[str] = mapped_column(Text, default="")
    parsed: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    accepted_count: Mapped[int] = mapped_column(Integer, default=0)
    rejected: Mapped[list] = mapped_column(JSON, default=list)
    suggested_categories: Mapped[list] = mapped_column(JSON, default=list)
    relationships_found: Mapped[list] = mapped_column(JSON, default=list)
    explanation: Mapped[str] = mapped_column(Text, default="")
    injection_flags: Mapped[list] = mapped_column(JSON, default=list)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Indicator(Base):
    __tablename__ = "indicators"
    id: Mapped[int] = mapped_column(primary_key=True)
    complaint_id: Mapped[int] = mapped_column(ForeignKey("complaints.id"))
    type: Mapped[str] = mapped_column(String(40))
    raw_value: Mapped[str] = mapped_column(Text)
    normalized_value: Mapped[str] = mapped_column(String(600))
    method: Mapped[str] = mapped_column(String(20))  # DETERMINISTIC | LLM
    source_field: Mapped[str] = mapped_column(String(40))
    span_start: Mapped[int] = mapped_column(Integer)
    span_end: Mapped[int] = mapped_column(Integer)
    confidence: Mapped[float] = mapped_column(Float)
    uncertainty: Mapped[str] = mapped_column(String(300), default="")
    needs_review: Mapped[bool] = mapped_column(Boolean, default=False)
    context: Mapped[str] = mapped_column(Text, default="")
    extraction_id: Mapped[int | None] = mapped_column(ForeignKey("llm_extractions.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    complaint: Mapped[Complaint] = relationship(back_populates="indicators")
    __table_args__ = (UniqueConstraint("complaint_id", "type", "normalized_value", "source_field", "span_start"),
                      Index("ix_ind_norm", "type", "normalized_value"))


class Domain(Base):
    __tablename__ = "domains"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(253), unique=True)
    registered_domain: Mapped[str] = mapped_column(String(253))
    status: Mapped[str] = mapped_column(String(40), default="New")
    blacklist_status: Mapped[str] = mapped_column(String(40), default="Unknown")
    blacklist_source: Mapped[str] = mapped_column(String(300), default="")
    blacklist_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    __table_args__ = (CheckConstraint(_in("status", DOMAIN_STATES), name="ck_domain_status"),
                      CheckConstraint(_in("blacklist_status", BLACKLIST_STATES), name="ck_domain_bl"))


class DomainStatusHistory(Base):
    __tablename__ = "domain_status_history"
    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"))
    field: Mapped[str] = mapped_column(String(30))  # status | blacklist_status
    old_value: Mapped[str | None] = mapped_column(String(60), nullable=True)
    new_value: Mapped[str] = mapped_column(String(60))
    reason: Mapped[str] = mapped_column(String(500), default="")
    supporting_record: Mapped[str] = mapped_column(String(300), default="")
    actor: Mapped[str] = mapped_column(String(80), default="system")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class BlacklistSource(Base):
    __tablename__ = "blacklist_sources"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    kind: Mapped[str] = mapped_column(String(40))  # SEEDED_LOCAL | FEED | INSTITUTIONAL
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    authorisation_ref: Mapped[str] = mapped_column(String(200), default="")
    description: Mapped[str] = mapped_column(String(400), default="")
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)


class BlacklistRecord(Base):
    __tablename__ = "blacklist_records"
    id: Mapped[int] = mapped_column(primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("blacklist_sources.id"))
    indicator_type: Mapped[str] = mapped_column(String(40))
    value: Mapped[str] = mapped_column(String(600))
    state: Mapped[str] = mapped_column(String(40))
    reference: Mapped[str] = mapped_column(String(300), default="")
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    __table_args__ = (CheckConstraint(_in("state", ["Confirmed Blacklisted", "Reported", "Suspected"]),
                                      name="ck_bl_state"), Index("ix_bl_val", "indicator_type", "value"))


class ConnectorConfig(Base):
    __tablename__ = "connector_configs"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(80), unique=True)
    kind: Mapped[str] = mapped_column(String(40))
    institutional: Mapped[bool] = mapped_column(Boolean, default=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    authorisation_ref: Mapped[str] = mapped_column(String(200), default="")
    description: Mapped[str] = mapped_column(String(400), default="")
    status: Mapped[str] = mapped_column(String(40), default="DISABLED")


class Enrichment(Base):
    __tablename__ = "enrichments"
    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"))
    kind: Mapped[str] = mapped_column(String(30))  # dns|rdap|tls|ip|asn|hosting|history
    data: Mapped[dict] = mapped_column(JSON)
    source: Mapped[str] = mapped_column(String(120))
    method: Mapped[str] = mapped_column(String(120))
    retrieved_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    freshness: Mapped[str] = mapped_column(String(60), default="live")
    connector_status: Mapped[str] = mapped_column(String(40), default="OK")  # OK|NOT ASSESSED|UNKNOWN|ERROR
    evidence_id: Mapped[int | None] = mapped_column(ForeignKey("evidence_artefacts.id"), nullable=True)
    capture_id: Mapped[int | None] = mapped_column(ForeignKey("website_captures.id"), nullable=True)


class WebsiteCapture(Base):
    __tablename__ = "website_captures"
    id: Mapped[int] = mapped_column(primary_key=True)
    complaint_id: Mapped[int | None] = mapped_column(ForeignKey("complaints.id"), nullable=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"))
    original_url: Mapped[str] = mapped_column(String(2000))
    final_url: Mapped[str] = mapped_column(String(2000), default="")
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    access_state: Mapped[str] = mapped_column(String(30))
    access_detail: Mapped[str] = mapped_column(String(500), default="")
    redirect_chain: Mapped[list] = mapped_column(JSON, default=list)
    title: Mapped[str] = mapped_column(String(500), default="")
    visible_text: Mapped[str] = mapped_column(Text, default="")
    forms: Mapped[list] = mapped_column(JSON, default=list)
    contacts: Mapped[dict] = mapped_column(JSON, default=dict)
    claims: Mapped[list] = mapped_column(JSON, default=list)
    network: Mapped[dict] = mapped_column(JSON, default=dict)
    environment: Mapped[dict] = mapped_column(JSON, default=dict)
    analysis: Mapped[dict] = mapped_column(JSON, default=dict)  # C5 fingerprints & observations
    screenshot_evidence_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    html_evidence_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    purpose: Mapped[str] = mapped_column(String(20), default="INVESTIGATION")  # INVESTIGATION | MONITORING


class WebsiteFinding(Base):
    __tablename__ = "website_findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    capture_id: Mapped[int] = mapped_column(ForeignKey("website_captures.id"))
    code: Mapped[str] = mapped_column(String(60))
    description: Mapped[str] = mapped_column(String(500))
    observation_class: Mapped[str] = mapped_column(String(30))  # DIRECT | STATIC_CODE | DERIVED | TECHNICAL_CORRELATION
    evidence_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    human_state: Mapped[str] = mapped_column(String(20), default="PENDING")


class PaymentIdentifier(Base):
    __tablename__ = "payment_identifiers"
    id: Mapped[int] = mapped_column(primary_key=True)
    type: Mapped[str] = mapped_column(String(30))
    canonical: Mapped[str] = mapped_column(String(300))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    __table_args__ = (UniqueConstraint("type", "canonical"),)


class PaymentMethod(Base):
    __tablename__ = "payment_methods"
    id: Mapped[int] = mapped_column(primary_key=True)
    capture_id: Mapped[int] = mapped_column(ForeignKey("website_captures.id"))
    mode: Mapped[str] = mapped_column(String(40))
    identifier_id: Mapped[int | None] = mapped_column(ForeignKey("payment_identifiers.id"), nullable=True)
    identifier: Mapped[str] = mapped_column(String(300), default="")
    gateway: Mapped[str] = mapped_column(String(120), default="")
    gateway_domain: Mapped[str] = mapped_column(String(253), default="")
    beneficiary: Mapped[str] = mapped_column(String(200), default="")
    detection_method: Mapped[str] = mapped_column(String(120), default="")
    confidence: Mapped[float] = mapped_column(Float, default=1.0)
    in_image: Mapped[bool] = mapped_column(Boolean, default=False)
    evidence_id: Mapped[int | None] = mapped_column(Integer, nullable=True)


class PaymentRedFlag(Base):
    __tablename__ = "payment_red_flags"
    id: Mapped[int] = mapped_column(primary_key=True)
    capture_id: Mapped[int] = mapped_column(ForeignKey("website_captures.id"))
    flag_no: Mapped[int] = mapped_column(Integer)
    name: Mapped[str] = mapped_column(String(200))
    weight: Mapped[float] = mapped_column(Float)
    state: Mapped[str] = mapped_column(String(20))  # TRIGGERED | NOT_TRIGGERED | NOT_APPLICABLE | NOT_ASSESSED
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    reason: Mapped[str] = mapped_column(String(600), default="")
    evidence_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    human_state: Mapped[str] = mapped_column(String(20), default="PENDING")  # PENDING|CONFIRMED|REJECTED
    __table_args__ = (UniqueConstraint("capture_id", "flag_no"),)


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"
    id: Mapped[int] = mapped_column(primary_key=True)
    capture_id: Mapped[int] = mapped_column(ForeignKey("website_captures.id"))
    dimension_scores: Mapped[dict] = mapped_column(JSON)
    priority: Mapped[float | None] = mapped_column(Float, nullable=True)
    level: Mapped[str] = mapped_column(String(30))
    floors_applied: Mapped[list] = mapped_column(JSON, default=list)
    payment_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    triggered_flags: Mapped[int] = mapped_column(Integer, default=0)
    applicable_criteria: Mapped[int] = mapped_column(Integer, default=0)
    redflag_pct: Mapped[float | None] = mapped_column(Float, nullable=True)
    coverage: Mapped[dict] = mapped_column(JSON, default=dict)
    weights_version: Mapped[str] = mapped_column(String(40), default="expert-prior-v1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    contributions: Mapped[list["RiskContribution"]] = relationship(cascade="all, delete-orphan")


class RiskContribution(Base):
    __tablename__ = "risk_contributions"
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("risk_assessments.id"))
    indicator_id: Mapped[str] = mapped_column(String(80))
    dimension: Mapped[str] = mapped_column(String(20))
    description: Mapped[str] = mapped_column(String(500))
    evidence_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    evidence_family: Mapped[str] = mapped_column(String(60), default="")
    tier: Mapped[str] = mapped_column(String(20))
    original_weight: Mapped[float] = mapped_column(Float)
    effective_weight: Mapped[float] = mapped_column(Float)
    detector_confidence: Mapped[float] = mapped_column(Float)
    corroboration_ref: Mapped[str] = mapped_column(String(200), default="")
    contribution: Mapped[float] = mapped_column(Float)
    counted: Mapped[bool] = mapped_column(Boolean, default=True)
    reason: Mapped[str] = mapped_column(String(600))


class WebsiteClassification(Base):
    __tablename__ = "website_classifications"
    id: Mapped[int] = mapped_column(primary_key=True)
    capture_id: Mapped[int] = mapped_column(ForeignKey("website_captures.id"))
    kind: Mapped[str] = mapped_column(String(20))  # website_type | fraud_type
    label: Mapped[str] = mapped_column(String(120))
    family: Mapped[str] = mapped_column(String(10), default="")
    signal_kinds: Mapped[list] = mapped_column(JSON, default=list)
    signals: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(20))  # WEAK_SIGNAL | PROPOSED | CONFIRMED | REJECTED
    classification_confidence: Mapped[float | None] = mapped_column(Float, nullable=True)  # None = not calibrated


class InfrastructureEntity(Base):
    __tablename__ = "infrastructure_entities"
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(30))
    value: Mapped[str] = mapped_column(String(400))
    __table_args__ = (UniqueConstraint("kind", "value"),)


class CorrelationEdge(Base):
    __tablename__ = "correlation_edges"
    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"))
    entity_id: Mapped[int] = mapped_column(ForeignKey("infrastructure_entities.id"))
    capture_id: Mapped[int | None] = mapped_column(ForeignKey("website_captures.id"), nullable=True)
    relation: Mapped[str] = mapped_column(String(60))
    observation_class: Mapped[str] = mapped_column(String(30), default="TECHNICAL_CORRELATION")
    note: Mapped[str] = mapped_column(String(300), default="Technical link only; not proof of common ownership.")
    __table_args__ = (UniqueConstraint("domain_id", "entity_id", "relation"),)


class EvidenceArtefact(Base):
    __tablename__ = "evidence_artefacts"
    id: Mapped[int] = mapped_column(primary_key=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size: Mapped[int] = mapped_column(Integer)
    mime: Mapped[str] = mapped_column(String(100))
    kind: Mapped[str] = mapped_column(String(40))
    parent_id: Mapped[int | None] = mapped_column(ForeignKey("evidence_artefacts.id"), nullable=True)
    capture_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    domain_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    source_url: Mapped[str] = mapped_column(String(2000), default="")
    method: Mapped[str] = mapped_column(String(120), default="")
    captured_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    meta: Mapped[dict] = mapped_column(JSON, default=dict)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)


class EvidenceManifest(Base):
    __tablename__ = "evidence_manifests"
    id: Mapped[int] = mapped_column(primary_key=True)
    capture_id: Mapped[int] = mapped_column(ForeignKey("website_captures.id"))
    manifest: Mapped[dict] = mapped_column(JSON)
    manifest_sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CustodyEvent(Base):
    """Append-only, hash-chained."""
    __tablename__ = "custody_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    evidence_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    action: Mapped[str] = mapped_column(String(40))
    actor: Mapped[str] = mapped_column(String(80))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    event_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class MonitoringConfig(Base):
    __tablename__ = "monitoring_configs"
    id: Mapped[int] = mapped_column(primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"))
    url: Mapped[str] = mapped_column(String(2000))
    interval_seconds: Mapped[int] = mapped_column(Integer, default=3600)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    __table_args__ = (CheckConstraint("interval_seconds >= 1", name="ck_interval"),)


class MonitoringSnapshot(Base):
    __tablename__ = "monitoring_snapshots"
    id: Mapped[int] = mapped_column(primary_key=True)
    config_id: Mapped[int] = mapped_column(ForeignKey("monitoring_configs.id"))
    taken_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    availability_state: Mapped[str] = mapped_column(String(30))
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dns: Mapped[dict] = mapped_column(JSON, default=dict)
    ips: Mapped[list] = mapped_column(JSON, default=list)
    tls: Mapped[dict] = mapped_column(JSON, default=dict)
    content_sha256: Mapped[str] = mapped_column(String(64), default="")
    payment_ids: Mapped[list] = mapped_column(JSON, default=list)
    blacklist_status: Mapped[str] = mapped_column(String(40), default="Unknown")
    evidence_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    text_excerpt: Mapped[str] = mapped_column(Text, default="")


class MonitoringAlert(Base):
    __tablename__ = "monitoring_alerts"
    id: Mapped[int] = mapped_column(primary_key=True)
    config_id: Mapped[int] = mapped_column(ForeignKey("monitoring_configs.id"))
    before_snapshot_id: Mapped[int] = mapped_column(ForeignKey("monitoring_snapshots.id"))
    after_snapshot_id: Mapped[int] = mapped_column(ForeignKey("monitoring_snapshots.id"))
    changes: Mapped[list] = mapped_column(JSON)
    severity: Mapped[str] = mapped_column(String(20))
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Case(Base):
    """Investigation record for one website capture; carries the human-verified decision."""
    __tablename__ = "cases"
    id: Mapped[int] = mapped_column(primary_key=True)
    capture_id: Mapped[int] = mapped_column(ForeignKey("website_captures.id"), unique=True)
    complaint_id: Mapped[int | None] = mapped_column(ForeignKey("complaints.id"), nullable=True)
    status: Mapped[str] = mapped_column(String(30), default="Needs Attention")
    human_verification: Mapped[str] = mapped_column(String(20), default="Pending")
    proposed_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    verified_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    remarks: Mapped[str] = mapped_column(Text, default="")
    action_recommended: Mapped[str] = mapped_column(String(30), default="Verify")
    review_step: Mapped[str] = mapped_column(String(30), default="PENDING_REVIEW")
    is_synthetic: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    __table_args__ = (CheckConstraint(_in("status", ["Needs Attention", "Suspicious", "Scam", "Safe"]),
                                      name="ck_case_status"),)


class HumanReview(Base):
    __tablename__ = "human_reviews"
    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"))
    target_type: Mapped[str] = mapped_column(String(30))  # finding|red_flag|classification|indicator|case
    target_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    action: Mapped[str] = mapped_column(String(40))
    reason_code: Mapped[str] = mapped_column(String(60))
    remarks: Mapped[str] = mapped_column(Text, default="")
    actor_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    evidence_version: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class NoticeDraft(Base):
    __tablename__ = "notice_drafts"
    id: Mapped[int] = mapped_column(primary_key=True)
    case_id: Mapped[int] = mapped_column(ForeignKey("cases.id"))
    body: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(20), default="DRAFT")  # DRAFT | APPROVED
    created_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    approved_by: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    actor: Mapped[str] = mapped_column(String(80))
    action: Mapped[str] = mapped_column(String(80))
    target: Mapped[str] = mapped_column(String(200), default="")
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64))
    event_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WeightConfig(Base):
    """Versioned, admin-editable expert-prior weights (flag weights, dimension alphas)."""
    __tablename__ = "weight_configs"
    id: Mapped[int] = mapped_column(primary_key=True)
    key: Mapped[str] = mapped_column(String(80), unique=True)
    value: Mapped[float] = mapped_column(Float)
    updated_by: Mapped[str] = mapped_column(String(80), default="seed")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
