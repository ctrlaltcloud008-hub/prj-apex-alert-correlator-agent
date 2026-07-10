import typing
from datetime import datetime

# The transient-failure signal is shared with the Investigation Store library so
# a store-repository error is caught by the same handlers as an adapter error.
from investigation_store import DownstreamUnavailableError

from alert_correlator import classify, models

__all__ = [
    "CorrelatorRepository",
    "DownstreamUnavailableError",
    "EventPublisher",
    "OrchestratorTaskScheduler",
    "ServiceGraphClient",
    "ServiceGraphUnavailableError",
]


class ServiceGraphUnavailableError(Exception):
    """The service-graph MCP could not answer.

    Distinct from :class:`DownstreamUnavailableError`: the Correlator degrades to
    independent Investigations rather than failing the correlation task, so an
    unavailable graph never blocks reliable alert handling.
    """


class CorrelatorRepository(typing.Protocol):
    """Reads durable Alert Records and commits classification decisions.

    A single repository owns the atomic write spanning ``investigations``,
    ``investigation_events``, the ``alert_records`` classification/link, and the
    outbox — mirroring the Collector's single-transaction repository.
    """

    async def get_alert_record(
        self, alert_record_id: str
    ) -> models.AlertRecord | None: ...

    async def find_active_investigation_by_fingerprint(
        self, failure_fingerprint: str
    ) -> models.Investigation | None: ...

    async def list_pending_cohort(
        self, anchor: models.AlertRecord, window_seconds: int
    ) -> list[models.AlertRecord]: ...

    async def list_recent_correlated_investigations(
        self, not_before: datetime
    ) -> list[models.Investigation]: ...

    async def persist_classification(
        self,
        decision: classify.ClassificationDecision,
        anchor: models.AlertRecord,
        now: datetime,
    ) -> models.PersistResult: ...

    async def list_pending_events(
        self, limit: int = 100
    ) -> list[models.StoreEvent]: ...

    async def mark_event_published(
        self, event_id: str, published_at: datetime
    ) -> None: ...

    async def mark_investigation_dispatched(
        self, investigation_id: str, dispatched_at: datetime
    ) -> None: ...


class ServiceGraphClient(typing.Protocol):
    """The Correlator's window onto the service-graph MCP.

    Wraps the typed ``get_shared_infrastructure`` tool: given the cohort's distinct
    services, it returns the shared Spanner databases, Pub/Sub topics, and GCS
    buckets covering at least ``min_services`` of them. Each is a Correlation
    Candidate — a possible shared cause, never a diagnosed root cause.
    """

    async def get_shared_infrastructure(
        self, service_names: list[str], min_services: int = 3
    ) -> list[models.CorrelationCandidate]: ...


class OrchestratorTaskScheduler(typing.Protocol):
    async def schedule(self, task: models.OrchestratorTask) -> None: ...


class EventPublisher(typing.Protocol):
    async def publish(self, event: models.CorrelatorEvent) -> None: ...
