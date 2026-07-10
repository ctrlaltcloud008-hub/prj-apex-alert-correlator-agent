"""Correlator domain types.

Persisted-row types and shared domain enums come from the Investigation Store
library (``investigation_store.models``) so the correlator and the store share
one vocabulary. Only correlator-local types (the emitted event, the interleaved
investigation-event row it writes, and the Orchestrator task) are defined here.
"""

from datetime import datetime

import pydantic
from investigation_store.models import (
    AlertClassification,
    AlertRecord,
    CorrelationCandidate,
    CorrelationMode,
    Investigation,
    InvestigationOrigin,
    InvestigationStatus,
    MonitoringState,
    PersistResult,
    PlannedInvestigation,
    Severity,
    StoreEvent,
)

__all__ = [
    "AlertClassification",
    "AlertRecord",
    "CorrelationCandidate",
    "CorrelationMode",
    "CorrelatorEvent",
    "Investigation",
    "InvestigationEvent",
    "InvestigationOrigin",
    "InvestigationStatus",
    "MonitoringState",
    "OrchestratorTask",
    "PersistResult",
    "PlannedInvestigation",
    "Severity",
    "StoreEvent",
]


class CorrelatorEvent(StoreEvent):
    """A store audit event emitted by the correlator.

    Fixes the correlator's actor so existing call sites need not pass it.
    """

    actor: str = "alert-correlator"


class InvestigationEvent(pydantic.BaseModel):
    """An immutable audit row in ``investigation_events``, interleaved."""

    investigation_id: str
    event_id: str
    event_type: str
    occurred_at: datetime
    payload: dict[str, object] = pydantic.Field(default_factory=dict)


class OrchestratorTask(pydantic.BaseModel):
    """The single task enqueued per created Investigation.

    Carries only stable identity and priority; the Orchestrator loads full
    context from Spanner rather than trusting the payload.
    """

    investigation_id: str
    task_name: str
    task_type: str = "investigate"
    priority: str
