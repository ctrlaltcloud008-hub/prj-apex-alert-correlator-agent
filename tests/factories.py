"""Constructors for domain objects used across correlator tests."""

import uuid
from datetime import UTC, datetime

from alert_correlator import models

_DEFAULT_NOW = datetime(2026, 6, 19, 10, 0, tzinfo=UTC)


def make_alert_record(
    *,
    service_name: str = "prj-apex-probe-service",
    severity: models.Severity = models.Severity.HIGH,
    classification: models.AlertClassification = models.AlertClassification.PENDING,
    monitoring_state: models.MonitoringState = models.MonitoringState.OPEN,
    monitoring_opened_at: datetime = _DEFAULT_NOW,
    monitoring_closed_at: datetime | None = None,
    failure_fingerprint: str | None = None,
    investigation_id: str | None = None,
    alert_record_id: str | None = None,
) -> models.AlertRecord:
    """Build an :class:`~alert_correlator.models.AlertRecord` with sane defaults."""
    record_id = alert_record_id or str(uuid.uuid4())
    return models.AlertRecord(
        alert_record_id=record_id,
        source="cloud_monitoring",
        external_incident_id=f"incident-{record_id}",
        alert_name="probe-high-errors",
        service_name=service_name,
        severity=severity,
        condition_name="ffprobe_timeout_count > 0",
        error_code="FFPROBE_TIMEOUT",
        resource_type="k8s_container",
        failure_fingerprint=failure_fingerprint
        or (record_id.replace("-", "") * 2)[:64],
        monitoring_state=monitoring_state,
        classification=classification,
        investigation_id=investigation_id,
        monitoring_opened_at=monitoring_opened_at,
        monitoring_closed_at=monitoring_closed_at,
        first_received_at=monitoring_opened_at,
        last_received_at=monitoring_opened_at,
        labels={"pipeline_stage": "VALIDATING"},
        correlation_due_at=None,
        correlation_scheduled_at=None,
        created_at=monitoring_opened_at,
        updated_at=monitoring_opened_at,
    )


def make_investigation(
    *,
    investigation_id: str | None = None,
    origin: models.InvestigationOrigin = models.InvestigationOrigin.CORRELATED,
    status: models.InvestigationStatus = models.InvestigationStatus.OPEN,
    severity: models.Severity = models.Severity.HIGH,
    correlation_mode: models.CorrelationMode = models.CorrelationMode.NORMAL,
    correlation_candidates: list[models.CorrelationCandidate] | None = None,
    orchestrator_dispatched_at: datetime | None = _DEFAULT_NOW,
    created_at: datetime = _DEFAULT_NOW,
) -> models.Investigation:
    """Build an :class:`~alert_correlator.models.Investigation` with sane defaults."""
    return models.Investigation(
        investigation_id=investigation_id or str(uuid.uuid4()),
        origin=origin,
        status=status,
        severity=severity,
        priority=severity.value,
        correlation_mode=correlation_mode,
        correlation_candidates=correlation_candidates or [],
        orchestrator_dispatched_at=orchestrator_dispatched_at,
        created_at=created_at,
        updated_at=created_at,
    )
