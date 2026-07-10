"""In-memory adapters selected under ``ENV=local`` (and in tests).

They keep the classification/creation write atomic in intent — a single lock
guards the whole persist — so behaviour matches the Spanner transaction the GCP
adapter runs.
"""

import asyncio
import uuid
from datetime import datetime, timedelta

from alert_correlator import classify, models

_EVENT_NAMESPACE = uuid.UUID("b3d5f0a2-8c1e-4a7b-9f2d-6e4c1a0b7d33")

_ORIGIN_TO_CLASSIFICATION = {
    models.InvestigationOrigin.INDEPENDENT: models.AlertClassification.INDEPENDENT,
    models.InvestigationOrigin.CORRELATED: models.AlertClassification.CORRELATED,
}

_SEVERITY_ORDER = {
    models.Severity.LOW: 0,
    models.Severity.MEDIUM: 1,
    models.Severity.HIGH: 2,
    models.Severity.CRITICAL: 3,
}


def _outbox_event_id(key: str, event_type: str) -> str:
    return str(uuid.uuid5(_EVENT_NAMESPACE, f"{key}:{event_type}"))


class InMemoryCorrelatorRepository:
    def __init__(self) -> None:
        self.records: dict[str, models.AlertRecord] = {}
        self.investigations: dict[str, models.Investigation] = {}
        self.investigation_events: list[models.InvestigationEvent] = []
        self.events: dict[str, models.CorrelatorEvent] = {}
        self.published_event_ids: set[str] = set()
        self._lock = asyncio.Lock()

    async def get_alert_record(self, alert_record_id: str) -> models.AlertRecord | None:
        async with self._lock:
            record = self.records.get(alert_record_id)
            return record.model_copy(deep=True) if record else None

    async def find_active_investigation_by_fingerprint(
        self, failure_fingerprint: str
    ) -> models.Investigation | None:
        async with self._lock:
            for record in self.records.values():
                if (
                    record.failure_fingerprint == failure_fingerprint
                    and record.investigation_id is not None
                ):
                    investigation = self.investigations.get(record.investigation_id)
                    if (
                        investigation is not None
                        and investigation.status is models.InvestigationStatus.OPEN
                    ):
                        return investigation.model_copy(deep=True)
            return None

    async def list_pending_cohort(
        self, anchor: models.AlertRecord, window_seconds: int
    ) -> list[models.AlertRecord]:
        earliest = anchor.monitoring_opened_at - timedelta(seconds=window_seconds)
        latest = anchor.monitoring_opened_at + timedelta(seconds=window_seconds)
        async with self._lock:
            return [
                record.model_copy(deep=True)
                for record in self.records.values()
                if record.alert_record_id != anchor.alert_record_id
                and record.classification is models.AlertClassification.PENDING
                and record.monitoring_state is models.MonitoringState.OPEN
                and earliest <= record.monitoring_opened_at <= latest
            ]

    async def list_recent_correlated_investigations(
        self, not_before: datetime
    ) -> list[models.Investigation]:
        async with self._lock:
            return [
                investigation.model_copy(deep=True)
                for investigation in self.investigations.values()
                if investigation.origin is models.InvestigationOrigin.CORRELATED
                and investigation.status is models.InvestigationStatus.OPEN
                and investigation.created_at >= not_before
            ]

    async def persist_classification(
        self,
        decision: classify.ClassificationDecision,
        anchor: models.AlertRecord,
        now: datetime,
    ) -> models.PersistResult:
        async with self._lock:
            if decision.kind is classify.DecisionKind.NO_OP:
                record = self.records.get(anchor.alert_record_id)
                investigation = (
                    self.investigations.get(record.investigation_id)
                    if record is not None and record.investigation_id is not None
                    else None
                )
                if (
                    investigation is not None
                    and investigation.orchestrator_dispatched_at is None
                ):
                    return models.PersistResult(
                        investigations_to_dispatch=[investigation]
                    )
                return models.PersistResult()
            if decision.kind is classify.DecisionKind.SELF_RESOLVED:
                self._set_classification(
                    anchor.alert_record_id,
                    models.AlertClassification.SELF_RESOLVED,
                    None,
                    now,
                )
                self._append_outbox_event(
                    "ALERT_SELF_RESOLVED", decision, anchor, now, None
                )
                return models.PersistResult()
            if decision.attachment is not None:
                self._apply_attachment(decision.attachment, decision, anchor, now)
                return models.PersistResult()
            return self._create_investigations(decision, anchor, now)

    def _create_investigations(
        self,
        decision: classify.ClassificationDecision,
        anchor: models.AlertRecord,
        now: datetime,
    ) -> models.PersistResult:
        created: list[models.Investigation] = []
        for planned in decision.new_investigations:
            investigation = models.Investigation(
                investigation_id=str(uuid.uuid4()),
                origin=planned.origin,
                status=models.InvestigationStatus.OPEN,
                severity=planned.severity,
                priority=planned.severity.value,
                correlation_mode=planned.correlation_mode,
                correlation_candidates=planned.correlation_candidates,
                created_at=now,
                updated_at=now,
            )
            self.investigations[investigation.investigation_id] = investigation
            self._append_investigation_event(
                investigation.investigation_id,
                "INVESTIGATION_CREATED",
                now,
                {
                    "origin": investigation.origin.value,
                    "severity": investigation.severity.value,
                    "correlation_mode": investigation.correlation_mode.value,
                },
            )
            classification = _ORIGIN_TO_CLASSIFICATION[planned.origin]
            for record_id in planned.alert_record_ids:
                self._set_classification(
                    record_id, classification, investigation.investigation_id, now
                )
            self._append_outbox_event(
                "INVESTIGATION_CREATED",
                decision,
                anchor,
                now,
                investigation,
            )
            created.append(investigation)
        if any(
            planned.correlation_mode is models.CorrelationMode.DEGRADED_NO_KG
            for planned in decision.new_investigations
        ):
            self._append_outbox_event(
                "CORRELATION_DEGRADED", decision, anchor, now, None
            )
        return models.PersistResult(
            created_investigations=created,
            investigations_to_dispatch=created,
        )

    def _apply_attachment(
        self,
        attachment: classify.Attachment,
        decision: classify.ClassificationDecision,
        anchor: models.AlertRecord,
        now: datetime,
    ) -> None:
        self._set_classification(
            attachment.alert_record_id,
            attachment.classification,
            attachment.investigation_id,
            now,
        )
        if attachment.classification is models.AlertClassification.CORRELATED:
            investigation = self.investigations[attachment.investigation_id]
            severity = max(
                (investigation.severity, anchor.severity),
                key=_SEVERITY_ORDER.__getitem__,
            )
            self.investigations[attachment.investigation_id] = investigation.model_copy(
                update={
                    "severity": severity,
                    "priority": severity.value,
                    "updated_at": now,
                }
            )
        self._append_investigation_event(
            attachment.investigation_id,
            f"{attachment.classification.value}_LINKED",
            now,
            {"alert_record_id": attachment.alert_record_id},
        )
        self._append_outbox_event(
            f"ALERT_{attachment.classification.value}",
            decision,
            anchor,
            now,
            self.investigations.get(attachment.investigation_id),
        )

    def _set_classification(
        self,
        alert_record_id: str,
        classification: models.AlertClassification,
        investigation_id: str | None,
        now: datetime,
    ) -> None:
        record = self.records[alert_record_id]
        # Conditional update: only a still-PENDING record may be classified, so a
        # redelivered task never reassigns an already-owned Alert Record.
        if record.classification is not models.AlertClassification.PENDING:
            return
        self.records[alert_record_id] = record.model_copy(
            update={
                "classification": classification,
                "investigation_id": investigation_id,
                "updated_at": now,
            }
        )

    def _append_investigation_event(
        self,
        investigation_id: str,
        event_type: str,
        occurred_at: datetime,
        payload: dict[str, object],
    ) -> None:
        self.investigation_events.append(
            models.InvestigationEvent(
                investigation_id=investigation_id,
                event_id=str(uuid.uuid4()),
                event_type=event_type,
                occurred_at=occurred_at,
                payload=payload,
            )
        )

    def _append_outbox_event(
        self,
        event_type: str,
        decision: classify.ClassificationDecision,
        anchor: models.AlertRecord,
        now: datetime,
        investigation: models.Investigation | None,
    ) -> None:
        # A created Investigation keys the event on its own id; a decision that
        # creates none (self-resolved, duplicate) keys on the anchor, so a retry
        # produces the same idempotent event id either way.
        key = (
            investigation.investigation_id
            if investigation is not None
            else anchor.alert_record_id
        )
        payload: dict[str, object] = {"kind": decision.kind.value}
        if investigation is not None:
            payload.update(
                origin=investigation.origin.value,
                severity=investigation.severity.value,
                correlation_mode=investigation.correlation_mode.value,
            )
        event = models.CorrelatorEvent(
            event_id=_outbox_event_id(key, event_type),
            event_type=event_type,
            occurred_at=now,
            alert_record_id=anchor.alert_record_id,
            investigation_id=investigation.investigation_id if investigation else None,
            failure_fingerprint=anchor.failure_fingerprint,
            payload=payload,
        )
        self.events[event.event_id] = event

    async def list_pending_events(
        self, limit: int = 100
    ) -> list[models.CorrelatorEvent]:
        async with self._lock:
            return [
                event.model_copy(deep=True)
                for event_id, event in self.events.items()
                if event_id not in self.published_event_ids
            ][:limit]

    async def mark_event_published(self, event_id: str, published_at: datetime) -> None:
        del published_at
        async with self._lock:
            self.published_event_ids.add(event_id)

    async def mark_investigation_dispatched(
        self, investigation_id: str, dispatched_at: datetime
    ) -> None:
        async with self._lock:
            investigation = self.investigations[investigation_id]
            self.investigations[investigation_id] = investigation.model_copy(
                update={
                    "orchestrator_dispatched_at": dispatched_at,
                    "updated_at": dispatched_at,
                }
            )


class InMemoryOrchestratorTaskScheduler:
    def __init__(self) -> None:
        self.tasks: dict[str, models.OrchestratorTask] = {}

    async def schedule(self, task: models.OrchestratorTask) -> None:
        self.tasks.setdefault(task.task_name, task)


class InMemoryServiceGraphClient:
    """A configurable fake for the service-graph MCP.

    Seed it with the shared resources the graph would report; it echoes back those
    covering at least ``min_services`` of the queried services, intersected with the
    query so a candidate only names services actually in the cohort.
    """

    def __init__(
        self, resources: list[models.CorrelationCandidate] | None = None
    ) -> None:
        self.resources = resources or []
        self.calls: list[tuple[list[str], int]] = []

    async def get_shared_infrastructure(
        self, service_names: list[str], min_services: int = 3
    ) -> list[models.CorrelationCandidate]:
        self.calls.append((list(service_names), min_services))
        queried = set(service_names)
        matches: list[models.CorrelationCandidate] = []
        for resource in self.resources:
            covered = [s for s in resource.service_names if s in queried]
            if len(set(covered)) >= min_services:
                matches.append(
                    models.CorrelationCandidate(
                        resource_type=resource.resource_type,
                        resource_identifier=resource.resource_identifier,
                        service_names=covered,
                    )
                )
        return matches


class InMemoryEventPublisher:
    def __init__(self) -> None:
        self.events: dict[str, models.CorrelatorEvent] = {}

    async def publish(self, event: models.CorrelatorEvent) -> None:
        self.events.setdefault(event.event_id, event.model_copy(deep=True))
