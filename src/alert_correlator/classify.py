"""The pure classification core of the Alert Correlator.

``classify`` is a deterministic function over already-loaded inputs. It performs
no I/O: the imperative shell loads inputs through ports, calls ``classify``, then
persists the decision and dispatches. Keeping the classification order pure makes
every branch testable without HTTP or a database.
"""

from datetime import datetime, timedelta

import pydantic

# The classification decision value objects are owned by the Investigation Store
# so the store's CorrelatorRepository persists exactly the enum the correlator
# decides with. The classification *algorithm* stays here.
from investigation_store.classification import (
    Attachment,
    ClassificationDecision,
    DecisionKind,
)

from alert_correlator import models

__all__ = [
    "Attachment",
    "ClassificationDecision",
    "ClassificationInputs",
    "DecisionKind",
    "classify",
]

_MIN_GROUP_SERVICES = 3

_SEVERITY_ORDER = {
    models.Severity.LOW: 0,
    models.Severity.MEDIUM: 1,
    models.Severity.HIGH: 2,
    models.Severity.CRITICAL: 3,
}


class ClassificationInputs(pydantic.BaseModel):
    """Everything ``classify`` needs to decide, loaded by the shell up front."""

    anchor: models.AlertRecord
    duplicate_investigation: models.Investigation | None = None
    recent_correlated_investigations: list[models.Investigation] = pydantic.Field(
        default_factory=list
    )
    late_shared_infrastructure: list[models.CorrelationCandidate] = pydantic.Field(
        default_factory=list
    )
    classification_time: datetime | None = None
    late_attachment_seconds: int = 0
    graph_degraded: bool = False
    cohort: list[models.AlertRecord] = pydantic.Field(default_factory=list)
    shared_infrastructure: list[models.CorrelationCandidate] | None = None
    window_seconds: int = 60




def classify(inputs: ClassificationInputs) -> ClassificationDecision:
    """Classify the anchor Alert Record against its already-loaded context.

    Applies the fixed classification order and returns a typed decision. The order
    is: (1) already-classified no-op, ... , independent.
    """
    anchor = inputs.anchor

    # (1) Already classified — a Collector retry or Cloud Tasks redelivery must
    # never reclassify a record that already advanced past PENDING.
    if anchor.classification is not models.AlertClassification.PENDING:
        return ClassificationDecision(kind=DecisionKind.NO_OP)

    # (2) The Monitoring Incident closed before we reached classification — a
    # transient blip that opens no diagnostic work and creates no Investigation.
    if anchor.monitoring_state is models.MonitoringState.CLOSED:
        return ClassificationDecision(kind=DecisionKind.SELF_RESOLVED)

    # (3) The Failure Fingerprint already belongs to a non-terminal Investigation —
    # a recurring signal feeds that one lifecycle instead of spawning another.
    if inputs.duplicate_investigation is not None:
        return ClassificationDecision(
            kind=DecisionKind.DUPLICATE,
            attachment=Attachment(
                investigation_id=inputs.duplicate_investigation.investigation_id,
                alert_record_id=anchor.alert_record_id,
                classification=models.AlertClassification.DUPLICATE,
            ),
        )

    # (4) A differently fingerprinted alert can arrive after its correlated group
    # was persisted. Attach only when the graph still confirms one of that group's
    # Correlation Candidates for the late alert's service.
    late_investigation = _late_correlated_investigation(inputs)
    if late_investigation is not None:
        return ClassificationDecision(
            kind=DecisionKind.LATE_CORRELATED,
            attachment=Attachment(
                investigation_id=late_investigation.investigation_id,
                alert_record_id=anchor.alert_record_id,
                classification=models.AlertClassification.CORRELATED,
            ),
        )

    # (4-6) Correlation over the cohort: group by shared infrastructure when at
    # least three distinct services share a confirmed resource inside the window;
    # everything unassigned becomes an independent Investigation.
    return _correlate(inputs)


def _late_correlated_investigation(
    inputs: ClassificationInputs,
) -> models.Investigation | None:
    if inputs.classification_time is None or inputs.late_attachment_seconds <= 0:
        return None
    not_before = inputs.classification_time - timedelta(
        seconds=inputs.late_attachment_seconds
    )
    confirmed_keys = {
        _stable_key(candidate)
        for candidate in inputs.late_shared_infrastructure
        if inputs.anchor.service_name in candidate.service_names
    }
    eligible = [
        investigation
        for investigation in inputs.recent_correlated_investigations
        if investigation.origin is models.InvestigationOrigin.CORRELATED
        and investigation.status is models.InvestigationStatus.OPEN
        and investigation.created_at >= not_before
        and any(
            _stable_key(candidate) in confirmed_keys
            for candidate in investigation.correlation_candidates
        )
    ]
    if not eligible:
        return None
    return min(
        eligible,
        key=lambda investigation: (
            -investigation.created_at.timestamp(),
            investigation.investigation_id,
        ),
    )


def cohort_service_names(
    anchor: models.AlertRecord,
    cohort: list[models.AlertRecord],
    window_seconds: int,
) -> list[str]:
    """The distinct services in the best window around the anchor, sorted.

    The shell uses this to decide whether to query shared infrastructure (needs at
    least three) and which service names to ask about — the same window ``classify``
    scores, so the two never disagree.
    """
    _, services = _best_window(
        anchor, _effective_cohort(anchor, cohort), window_seconds
    )
    return sorted(services)


def _effective_cohort(
    anchor: models.AlertRecord, cohort: list[models.AlertRecord]
) -> list[models.AlertRecord]:
    by_id: dict[str, models.AlertRecord] = {anchor.alert_record_id: anchor}
    for record in cohort:
        by_id.setdefault(record.alert_record_id, record)
    return list(by_id.values())


def _best_window(
    anchor: models.AlertRecord,
    effective: list[models.AlertRecord],
    window_seconds: int,
) -> tuple[list[models.AlertRecord], set[str]]:
    """The 60s window containing the anchor with the most distinct services.

    A sliding window whose ``max - min`` opened-at span is at most ``window_seconds``
    and that always includes the anchor. A ``-60s`` / ``+60s`` pair therefore never
    shares one window: they are 120s apart.
    """
    t0 = anchor.monitoring_opened_at
    span = timedelta(seconds=window_seconds)
    starts = sorted(
        {
            record.monitoring_opened_at
            for record in effective
            if t0 - span <= record.monitoring_opened_at <= t0
        }
    )
    best_records: list[models.AlertRecord] = []
    best_services: set[str] = set()
    for start in starts:
        window = [
            record
            for record in effective
            if start <= record.monitoring_opened_at <= start + span
        ]
        services = {record.service_name for record in window}
        if len(services) > len(best_services):
            best_records, best_services = window, services
    return best_records, best_services


def _stable_key(candidate: models.CorrelationCandidate) -> tuple[str, str]:
    return (candidate.resource_type, candidate.resource_identifier)


def _build_groups(
    window: list[models.AlertRecord],
    window_services: set[str],
    shared_infrastructure: list[models.CorrelationCandidate] | None,
) -> list[models.PlannedInvestigation]:
    """Partition the window into correlated groups, greedily and deterministically.

    Each round picks the candidate covering the most still-unassigned distinct
    services (ties broken by stable ``(resource_type, resource_identifier)`` order),
    forms a group when at least three services remain, and repeats. Every shared
    resource wholly within a group's service set is recorded on it as a Correlation
    Candidate. Records left unassigned are the caller's independent remainder.
    """
    candidates = sorted(shared_infrastructure or [], key=_stable_key)
    assigned_services: set[str] = set()
    groups: list[models.PlannedInvestigation] = []
    while True:
        best: models.CorrelationCandidate | None = None
        best_covered: set[str] = set()
        for candidate in candidates:
            covered = (
                set(candidate.service_names) & window_services
            ) - assigned_services
            if len(covered) >= _MIN_GROUP_SERVICES and len(covered) > len(best_covered):
                best, best_covered = candidate, covered
        if best is None:
            break
        assigned_services |= best_covered
        group_records = [
            record for record in window if record.service_name in best_covered
        ]
        group_candidates = [
            candidate
            for candidate in candidates
            if (set(candidate.service_names) & window_services)
            and set(candidate.service_names) & window_services <= best_covered
        ]
        groups.append(
            models.PlannedInvestigation(
                origin=models.InvestigationOrigin.CORRELATED,
                severity=_max_severity(group_records),
                alert_record_ids=[record.alert_record_id for record in group_records],
                correlation_candidates=group_candidates,
            )
        )
    return groups


def _max_severity(records: list[models.AlertRecord]) -> models.Severity:
    return max((record.severity for record in records), key=_SEVERITY_ORDER.__getitem__)


def _independent_investigation(
    record: models.AlertRecord,
    correlation_mode: models.CorrelationMode = models.CorrelationMode.NORMAL,
) -> models.PlannedInvestigation:
    return models.PlannedInvestigation(
        origin=models.InvestigationOrigin.INDEPENDENT,
        severity=record.severity,
        alert_record_ids=[record.alert_record_id],
        correlation_mode=correlation_mode,
    )


def _all_independent(
    effective: list[models.AlertRecord],
    correlation_mode: models.CorrelationMode = models.CorrelationMode.NORMAL,
) -> ClassificationDecision:
    return ClassificationDecision(
        kind=DecisionKind.INDEPENDENT,
        new_investigations=[
            _independent_investigation(record, correlation_mode) for record in effective
        ],
    )


def _correlate(inputs: ClassificationInputs) -> ClassificationDecision:
    anchor = inputs.anchor
    effective = _effective_cohort(anchor, inputs.cohort)
    if inputs.graph_degraded:
        return _all_independent(effective, models.CorrelationMode.DEGRADED_NO_KG)
    window, window_services = _best_window(anchor, effective, inputs.window_seconds)

    if len(window_services) < _MIN_GROUP_SERVICES:
        return _all_independent(effective)

    groups = _build_groups(window, window_services, inputs.shared_infrastructure)
    if not groups:
        return _all_independent(effective)

    grouped_ids = {
        record_id for group in groups for record_id in group.alert_record_ids
    }
    investigations = list(groups)
    investigations.extend(
        _independent_investigation(record)
        for record in effective
        if record.alert_record_id not in grouped_ids
    )

    kind = (
        DecisionKind.CORRELATED_GROUP
        if anchor.alert_record_id in grouped_ids
        else DecisionKind.INDEPENDENT
    )
    return ClassificationDecision(kind=kind, new_investigations=investigations)
