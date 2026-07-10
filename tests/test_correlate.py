from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from factories import make_alert_record, make_investigation
from fastapi.testclient import TestClient

from alert_correlator import __main__ as main_module
from alert_correlator import memory, models, ports

_T0 = datetime(2026, 6, 19, 10, 0, tzinfo=UTC)


@pytest.fixture
def repository() -> memory.InMemoryCorrelatorRepository:
    return memory.InMemoryCorrelatorRepository()


@pytest.fixture
def scheduler() -> memory.InMemoryOrchestratorTaskScheduler:
    return memory.InMemoryOrchestratorTaskScheduler()


@pytest.fixture
def publisher() -> memory.InMemoryEventPublisher:
    return memory.InMemoryEventPublisher()


@pytest.fixture
def service_graph() -> memory.InMemoryServiceGraphClient:
    return memory.InMemoryServiceGraphClient()


@pytest.fixture
def client(
    repository: memory.InMemoryCorrelatorRepository,
    scheduler: memory.InMemoryOrchestratorTaskScheduler,
    publisher: memory.InMemoryEventPublisher,
    service_graph: memory.InMemoryServiceGraphClient,
) -> Iterator[TestClient]:
    main_module.app.dependency_overrides[main_module.get_repository] = lambda: (
        repository
    )
    main_module.app.dependency_overrides[main_module.get_scheduler] = lambda: scheduler
    main_module.app.dependency_overrides[main_module.get_publisher] = lambda: publisher
    main_module.app.dependency_overrides[main_module.get_service_graph] = lambda: (
        service_graph
    )
    yield TestClient(main_module.app)
    main_module.app.dependency_overrides.clear()


def test_independent_alert_creates_one_investigation_and_dispatches_once(
    client: TestClient,
    repository: memory.InMemoryCorrelatorRepository,
    scheduler: memory.InMemoryOrchestratorTaskScheduler,
) -> None:
    anchor = make_alert_record(severity=models.Severity.HIGH)
    repository.records[anchor.alert_record_id] = anchor

    response = client.post(
        "/v1/correlate", json={"alert_record_id": anchor.alert_record_id}
    )

    assert response.status_code == 200
    assert len(repository.investigations) == 1
    investigation = next(iter(repository.investigations.values()))
    assert investigation.origin is models.InvestigationOrigin.INDEPENDENT
    assert investigation.severity is models.Severity.HIGH

    linked = repository.records[anchor.alert_record_id]
    assert linked.classification is models.AlertClassification.INDEPENDENT
    assert linked.investigation_id == investigation.investigation_id

    assert len(scheduler.tasks) == 1
    task = next(iter(scheduler.tasks.values()))
    assert task.task_name == f"investigate-{investigation.investigation_id}"
    assert task.task_type == "investigate"
    assert task.investigation_id == investigation.investigation_id
    assert task.priority == models.Severity.HIGH.value


def test_already_classified_record_is_a_no_op_without_side_effects(
    client: TestClient,
    repository: memory.InMemoryCorrelatorRepository,
    scheduler: memory.InMemoryOrchestratorTaskScheduler,
) -> None:
    anchor = make_alert_record(
        classification=models.AlertClassification.INDEPENDENT,
        investigation_id="inv-existing",
    )
    repository.records[anchor.alert_record_id] = anchor

    response = client.post(
        "/v1/correlate", json={"alert_record_id": anchor.alert_record_id}
    )

    assert response.status_code == 200
    assert repository.investigations == {}
    assert repository.records[anchor.alert_record_id].investigation_id == "inv-existing"
    assert scheduler.tasks == {}


def test_self_resolved_alert_creates_no_investigation_and_no_dispatch(
    client: TestClient,
    repository: memory.InMemoryCorrelatorRepository,
    scheduler: memory.InMemoryOrchestratorTaskScheduler,
) -> None:
    anchor = make_alert_record(
        monitoring_state=models.MonitoringState.CLOSED,
        monitoring_closed_at=make_alert_record().monitoring_opened_at,
    )
    repository.records[anchor.alert_record_id] = anchor

    response = client.post(
        "/v1/correlate", json={"alert_record_id": anchor.alert_record_id}
    )

    assert response.status_code == 200
    assert repository.investigations == {}
    linked = repository.records[anchor.alert_record_id]
    assert linked.classification is models.AlertClassification.SELF_RESOLVED
    assert linked.investigation_id is None
    assert scheduler.tasks == {}


def test_duplicate_attaches_to_existing_investigation_without_dispatch(
    client: TestClient,
    repository: memory.InMemoryCorrelatorRepository,
    scheduler: memory.InMemoryOrchestratorTaskScheduler,
) -> None:
    # A prior alert already opened an Investigation under this fingerprint.
    fingerprint = "f" * 64
    prior = make_alert_record(
        failure_fingerprint=fingerprint,
        classification=models.AlertClassification.INDEPENDENT,
        investigation_id="inv-active",
    )
    repository.records[prior.alert_record_id] = prior
    repository.investigations["inv-active"] = make_investigation(
        investigation_id="inv-active", status=models.InvestigationStatus.OPEN
    )
    anchor = make_alert_record(failure_fingerprint=fingerprint)
    repository.records[anchor.alert_record_id] = anchor

    response = client.post(
        "/v1/correlate", json={"alert_record_id": anchor.alert_record_id}
    )

    assert response.status_code == 200
    assert len(repository.investigations) == 1  # no new Investigation
    linked = repository.records[anchor.alert_record_id]
    assert linked.classification is models.AlertClassification.DUPLICATE
    assert linked.investigation_id == "inv-active"
    assert scheduler.tasks == {}


def test_late_correlated_alert_attaches_and_recomputes_severity(
    client: TestClient,
    repository: memory.InMemoryCorrelatorRepository,
    scheduler: memory.InMemoryOrchestratorTaskScheduler,
    service_graph: memory.InMemoryServiceGraphClient,
) -> None:
    now = datetime.now(tz=UTC)
    candidate = models.CorrelationCandidate(
        resource_type="spanner_database",
        resource_identifier="db-shared",
        service_names=["svc-a", "svc-b", "svc-c"],
    )
    repository.investigations["inv-correlated"] = make_investigation(
        investigation_id="inv-correlated",
        severity=models.Severity.LOW,
        correlation_candidates=[candidate],
        created_at=now - timedelta(seconds=30),
    )
    service_graph.resources = [
        candidate.model_copy(
            update={"service_names": ["svc-a", "svc-b", "svc-c", "svc-late"]}
        )
    ]
    anchor = make_alert_record(
        service_name="svc-late",
        severity=models.Severity.CRITICAL,
        monitoring_opened_at=now,
    )
    repository.records[anchor.alert_record_id] = anchor

    response = client.post(
        "/v1/correlate", json={"alert_record_id": anchor.alert_record_id}
    )

    assert response.status_code == 200
    assert len(repository.investigations) == 1
    investigation = repository.investigations["inv-correlated"]
    assert investigation.severity is models.Severity.CRITICAL
    linked = repository.records[anchor.alert_record_id]
    assert linked.classification is models.AlertClassification.CORRELATED
    assert linked.investigation_id == investigation.investigation_id
    assert scheduler.tasks == {}
    assert any(
        event.event_type == "CORRELATED_LINKED"
        for event in repository.investigation_events
    )


def test_three_service_cohort_forms_one_correlated_investigation(
    client: TestClient,
    repository: memory.InMemoryCorrelatorRepository,
    scheduler: memory.InMemoryOrchestratorTaskScheduler,
    service_graph: memory.InMemoryServiceGraphClient,
) -> None:
    service_graph.resources = [
        models.CorrelationCandidate(
            resource_type="spanner_database",
            resource_identifier="db-shared",
            service_names=["svc-a", "svc-b", "svc-c"],
        )
    ]
    anchor = make_alert_record(
        service_name="svc-a", severity=models.Severity.MEDIUM, monitoring_opened_at=_T0
    )
    b = make_alert_record(
        service_name="svc-b",
        severity=models.Severity.CRITICAL,
        monitoring_opened_at=_T0 + timedelta(seconds=10),
    )
    c = make_alert_record(
        service_name="svc-c",
        severity=models.Severity.LOW,
        monitoring_opened_at=_T0 + timedelta(seconds=20),
    )
    for record in (anchor, b, c):
        repository.records[record.alert_record_id] = record

    response = client.post(
        "/v1/correlate", json={"alert_record_id": anchor.alert_record_id}
    )

    assert response.status_code == 200
    assert len(repository.investigations) == 1
    investigation = next(iter(repository.investigations.values()))
    assert investigation.origin is models.InvestigationOrigin.CORRELATED
    assert investigation.severity is models.Severity.CRITICAL
    assert len(investigation.correlation_candidates) == 1
    for record in (anchor, b, c):
        linked = repository.records[record.alert_record_id]
        assert linked.classification is models.AlertClassification.CORRELATED
        assert linked.investigation_id == investigation.investigation_id
    assert len(scheduler.tasks) == 1
    task = next(iter(scheduler.tasks.values()))
    assert task.investigation_id == investigation.investigation_id


def test_two_service_cohort_stays_independent_without_querying_graph(
    client: TestClient,
    repository: memory.InMemoryCorrelatorRepository,
    scheduler: memory.InMemoryOrchestratorTaskScheduler,
    service_graph: memory.InMemoryServiceGraphClient,
) -> None:
    anchor = make_alert_record(service_name="svc-a", monitoring_opened_at=_T0)
    b = make_alert_record(
        service_name="svc-b", monitoring_opened_at=_T0 + timedelta(seconds=10)
    )
    for record in (anchor, b):
        repository.records[record.alert_record_id] = record

    response = client.post(
        "/v1/correlate", json={"alert_record_id": anchor.alert_record_id}
    )

    assert response.status_code == 200
    # Below the three-service threshold, the graph is never consulted.
    assert service_graph.calls == []
    assert len(repository.investigations) == 2
    assert all(
        inv.origin is models.InvestigationOrigin.INDEPENDENT
        for inv in repository.investigations.values()
    )
    assert len(scheduler.tasks) == 2


def test_graph_failure_creates_degraded_independent_investigations(
    client: TestClient,
    repository: memory.InMemoryCorrelatorRepository,
    scheduler: memory.InMemoryOrchestratorTaskScheduler,
    publisher: memory.InMemoryEventPublisher,
) -> None:
    class FailingServiceGraph:
        async def get_shared_infrastructure(
            self, service_names: list[str], min_services: int = 3
        ) -> list[models.CorrelationCandidate]:
            del service_names, min_services
            raise ports.ServiceGraphUnavailableError("graph unavailable")

    main_module.app.dependency_overrides[main_module.get_service_graph] = lambda: (
        FailingServiceGraph()
    )
    records = [
        make_alert_record(
            service_name=f"svc-{suffix}",
            monitoring_opened_at=_T0 + timedelta(seconds=index * 10),
        )
        for index, suffix in enumerate(("a", "b", "c"))
    ]
    for record in records:
        repository.records[record.alert_record_id] = record

    response = client.post(
        "/v1/correlate", json={"alert_record_id": records[0].alert_record_id}
    )

    assert response.status_code == 200
    assert len(repository.investigations) == 3
    assert all(
        investigation.origin is models.InvestigationOrigin.INDEPENDENT
        and investigation.correlation_mode is models.CorrelationMode.DEGRADED_NO_KG
        for investigation in repository.investigations.values()
    )
    assert len(scheduler.tasks) == 3
    assert any(
        event.event_type == "CORRELATION_DEGRADED"
        for event in publisher.events.values()
    )


def test_dispatch_failure_retries_existing_investigation_without_recreating(
    client: TestClient,
    repository: memory.InMemoryCorrelatorRepository,
    scheduler: memory.InMemoryOrchestratorTaskScheduler,
) -> None:
    class FailingScheduler:
        async def schedule(self, task: models.OrchestratorTask) -> None:
            del task
            raise ports.DownstreamUnavailableError("tasks unavailable")

    anchor = make_alert_record()
    repository.records[anchor.alert_record_id] = anchor
    main_module.app.dependency_overrides[main_module.get_scheduler] = lambda: (
        FailingScheduler()
    )

    first = client.post(
        "/v1/correlate", json={"alert_record_id": anchor.alert_record_id}
    )

    assert first.status_code == 503
    assert len(repository.investigations) == 1
    investigation_id = next(iter(repository.investigations))

    main_module.app.dependency_overrides[main_module.get_scheduler] = lambda: scheduler
    retry = client.post(
        "/v1/correlate", json={"alert_record_id": anchor.alert_record_id}
    )

    assert retry.status_code == 200
    assert list(repository.investigations) == [investigation_id]
    assert list(scheduler.tasks) == [f"investigate-{investigation_id}"]
