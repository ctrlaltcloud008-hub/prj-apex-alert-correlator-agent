import logging
from datetime import UTC, datetime, timedelta
from typing import Annotated

import fastapi
import pydantic

from alert_correlator import classify, logging_setup, memory, models, ports
from alert_correlator.settings import Settings

logging_setup.setup_logging()
log = logging.getLogger("alert_correlator.correlate")
app = fastapi.FastAPI(title="prj-apex-alert-correlator")

_settings = Settings.from_env()

if _settings.use_gcp:
    from investigation_store import CorrelatorRepository

    from alert_correlator.gcp import (
        CloudTasksOrchestratorScheduler,
        PubSubEventPublisher,
        ServiceGraphMcpClient,
    )

    _repository: ports.CorrelatorRepository = CorrelatorRepository(
        project_id=_settings.spanner_project_id or "",
        instance_id=_settings.spanner_instance_id or "",
        database_id=_settings.spanner_database_id or "",
    )
    _scheduler: ports.OrchestratorTaskScheduler = CloudTasksOrchestratorScheduler(
        project_id=_settings.tasks_project_id or "",
        location=_settings.tasks_location or "",
        queue=_settings.tasks_queue or "",
        orchestrator_url=_settings.orchestrator_url or "",
        orchestrator_audience=_settings.orchestrator_audience or "",
        service_account_email=_settings.tasks_service_account,
    )
    _publisher: ports.EventPublisher = PubSubEventPublisher(
        project_id=_settings.events_project_id or "",
        topic=_settings.events_topic or "",
    )
    _service_graph: ports.ServiceGraphClient = ServiceGraphMcpClient(
        base_url=_settings.service_graph_mcp_url or "",
    )
else:
    _repository = memory.InMemoryCorrelatorRepository()
    _scheduler = memory.InMemoryOrchestratorTaskScheduler()
    _publisher = memory.InMemoryEventPublisher()
    _service_graph = memory.InMemoryServiceGraphClient()


def get_repository() -> ports.CorrelatorRepository:
    return _repository


def get_scheduler() -> ports.OrchestratorTaskScheduler:
    return _scheduler


def get_publisher() -> ports.EventPublisher:
    return _publisher


def get_service_graph() -> ports.ServiceGraphClient:
    return _service_graph


def get_settings() -> Settings:
    return _settings


class CorrelateRequest(pydantic.BaseModel):
    alert_record_id: str


async def _load_classification_inputs(
    repository: ports.CorrelatorRepository,
    service_graph: ports.ServiceGraphClient,
    anchor: models.AlertRecord,
    window_seconds: int,
    classification_time: datetime,
    late_attachment_seconds: int,
) -> classify.ClassificationInputs:
    """Load the ports-backed context ``classify`` needs, following the fixed order.

    Only a still-PENDING, still-OPEN anchor can reach the dedup/grouping branches,
    so a record that would no-op or self-resolve costs no reads. Within that gate we
    stop at the first branch that can fire: a fingerprint duplicate never triggers a
    shared-infrastructure query.
    """
    duplicate_investigation = None
    recent_correlated_investigations: list[models.Investigation] = []
    late_shared_infrastructure: list[models.CorrelationCandidate] = []
    graph_degraded = False
    cohort: list[models.AlertRecord] = []
    shared_infrastructure = None
    would_proceed = (
        anchor.classification is models.AlertClassification.PENDING
        and anchor.monitoring_state is models.MonitoringState.OPEN
    )
    if would_proceed:
        duplicate_investigation = (
            await repository.find_active_investigation_by_fingerprint(
                anchor.failure_fingerprint
            )
        )
        if duplicate_investigation is None:
            recent_correlated_investigations = (
                await repository.list_recent_correlated_investigations(
                    classification_time - timedelta(seconds=late_attachment_seconds)
                )
            )
            late_services = {
                service_name
                for investigation in recent_correlated_investigations
                for candidate in investigation.correlation_candidates
                for service_name in candidate.service_names
            }
            late_services.add(anchor.service_name)
            if len(late_services) >= 3:
                try:
                    late_shared_infrastructure = (
                        await service_graph.get_shared_infrastructure(
                            sorted(late_services), min_services=3
                        )
                    )
                except ports.ServiceGraphUnavailableError:
                    graph_degraded = True
            cohort = await repository.list_pending_cohort(anchor, window_seconds)
            service_names = classify.cohort_service_names(
                anchor, cohort, window_seconds
            )
            if len(service_names) >= 3 and not graph_degraded:
                try:
                    shared_infrastructure = (
                        await service_graph.get_shared_infrastructure(
                            service_names, min_services=3
                        )
                    )
                except ports.ServiceGraphUnavailableError:
                    graph_degraded = True
    return classify.ClassificationInputs(
        anchor=anchor,
        duplicate_investigation=duplicate_investigation,
        recent_correlated_investigations=recent_correlated_investigations,
        late_shared_infrastructure=late_shared_infrastructure,
        classification_time=classification_time,
        late_attachment_seconds=late_attachment_seconds,
        graph_degraded=graph_degraded,
        cohort=cohort,
        shared_infrastructure=shared_infrastructure,
        window_seconds=window_seconds,
    )


async def _publish_pending_events(
    repository: ports.CorrelatorRepository,
    publisher: ports.EventPublisher,
) -> None:
    while events := await repository.list_pending_events(limit=100):
        for event in events:
            await publisher.publish(event)
            await repository.mark_event_published(event.event_id, datetime.now(tz=UTC))
        if len(events) < 100:
            return


@app.post("/v1/correlate", status_code=200)
async def correlate(
    payload: CorrelateRequest,
    repository: Annotated[ports.CorrelatorRepository, fastapi.Depends(get_repository)],
    scheduler: Annotated[
        ports.OrchestratorTaskScheduler, fastapi.Depends(get_scheduler)
    ],
    publisher: Annotated[ports.EventPublisher, fastapi.Depends(get_publisher)],
    service_graph: Annotated[
        ports.ServiceGraphClient, fastapi.Depends(get_service_graph)
    ],
    settings: Annotated[Settings, fastapi.Depends(get_settings)],
) -> dict[str, str]:
    now = datetime.now(tz=UTC)
    anchor = await repository.get_alert_record(payload.alert_record_id)
    if anchor is None:
        log.warning(
            "correlation task for unknown alert record: %s", payload.alert_record_id
        )
        return {"status": "skipped", "reason": "alert record not found"}

    inputs = await _load_classification_inputs(
        repository,
        service_graph,
        anchor,
        settings.correlation_window_seconds,
        now,
        settings.correlation_delay_seconds + settings.correlation_window_seconds,
    )
    decision = classify.classify(inputs)

    try:
        # Persist the classification transaction before any dispatch, so a crash
        # between the two never loses an Investigation.
        result = await repository.persist_classification(decision, anchor, now)
        for investigation in result.investigations_to_dispatch:
            await scheduler.schedule(
                models.OrchestratorTask(
                    investigation_id=investigation.investigation_id,
                    task_name=f"investigate-{investigation.investigation_id}",
                    priority=investigation.priority,
                )
            )
            await repository.mark_investigation_dispatched(
                investigation.investigation_id, datetime.now(tz=UTC)
            )
        await _publish_pending_events(repository, publisher)
    except ports.DownstreamUnavailableError as exc:
        raise fastapi.HTTPException(status_code=503, detail=str(exc)) from exc

    return {"status": "classified", "kind": decision.kind.value}


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok", "mode": "gcp" if _settings.use_gcp else "local"}
