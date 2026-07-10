"""Contract tests for the Correlator's GCP-backed adapters.

These exercise the wire shapes the adapters emit and parse without touching real
Google Cloud clients: the Cloud Tasks scheduler is driven through a fake client,
and the service-graph MCP client is driven through an ``httpx.MockTransport``.
"""

import asyncio
import json

import httpx
import pytest
from google.api_core import exceptions as google_exceptions

from alert_correlator import models, ports
from alert_correlator.gcp import (
    CloudTasksOrchestratorScheduler,
    ServiceGraphMcpClient,
)


class FakeCloudTasksClient:
    """Captures ``create_task`` requests and mirrors the real path helpers."""

    def __init__(self, error: Exception | None = None) -> None:
        self.requests: list[dict] = []
        self.timeouts: list[float | None] = []
        self._error = error

    def queue_path(self, project: str, location: str, queue: str) -> str:
        return f"projects/{project}/locations/{location}/queues/{queue}"

    def task_path(self, project: str, location: str, queue: str, task: str) -> str:
        return f"{self.queue_path(project, location, queue)}/tasks/{task}"

    async def create_task(self, request: dict, timeout: float | None = None) -> None:
        self.requests.append(request)
        self.timeouts.append(timeout)
        if self._error is not None:
            raise self._error


def _make_scheduler(fake: FakeCloudTasksClient) -> CloudTasksOrchestratorScheduler:
    scheduler = object.__new__(CloudTasksOrchestratorScheduler)
    scheduler._client = fake
    scheduler._project_id = "project"
    scheduler._location = "asia-south1"
    scheduler._queue = "orchestrator-tasks"
    scheduler._orchestrator_url = "https://orchestrator.example/tasks/investigate"
    scheduler._orchestrator_audience = "https://orchestrator.example"
    scheduler._service_account_email = "tasks@example.iam.gserviceaccount.com"
    return scheduler


def _make_task() -> models.OrchestratorTask:
    investigation_id = "a4b1a615-1354-4c38-ac92-03427b90c832"
    return models.OrchestratorTask(
        investigation_id=investigation_id,
        task_name=f"investigate-{investigation_id}",
        priority="P1",
    )


def test_orchestrator_task_contract_name_body_and_oidc() -> None:
    fake = FakeCloudTasksClient()
    scheduler = _make_scheduler(fake)
    task = _make_task()

    asyncio.run(scheduler.schedule(task))

    request = fake.requests[0]
    assert fake.timeouts == [5.0]
    assert request["parent"] == (
        "projects/project/locations/asia-south1/queues/orchestrator-tasks"
    )
    cloud_task = request["task"]
    assert cloud_task["name"].endswith(f"/tasks/investigate-{task.investigation_id}")
    # Orchestrator dispatch is immediate: no delay is scheduled.
    assert "schedule_time" not in cloud_task
    http_request = cloud_task["http_request"]
    assert http_request["headers"] == {"Content-Type": "application/json"}
    assert json.loads(http_request["body"]) == {
        "task_type": "investigate",
        "investigation_id": task.investigation_id,
        "priority": "P1",
    }
    assert http_request["oidc_token"] == {
        "service_account_email": "tasks@example.iam.gserviceaccount.com",
        "audience": "https://orchestrator.example",
    }


def test_orchestrator_task_without_service_account_omits_oidc() -> None:
    fake = FakeCloudTasksClient()
    scheduler = _make_scheduler(fake)
    scheduler._service_account_email = None

    asyncio.run(scheduler.schedule(_make_task()))

    http_request = fake.requests[0]["task"]["http_request"]
    assert "oidc_token" not in http_request


def test_orchestrator_task_is_idempotent_on_already_exists() -> None:
    fake = FakeCloudTasksClient(
        error=google_exceptions.AlreadyExists("task already exists")
    )
    scheduler = _make_scheduler(fake)

    # A re-dispatch of the same deterministic name must not raise.
    asyncio.run(scheduler.schedule(_make_task()))

    assert len(fake.requests) == 1


def test_orchestrator_task_wraps_transport_failure() -> None:
    fake = FakeCloudTasksClient(error=RuntimeError("deadline exceeded"))
    scheduler = _make_scheduler(fake)

    with pytest.raises(ports.DownstreamUnavailableError):
        asyncio.run(scheduler.schedule(_make_task()))


def _make_graph_client(handler) -> ServiceGraphMcpClient:
    client = object.__new__(ServiceGraphMcpClient)
    client._endpoint = "http://graph-builder:8090/mcp/"
    client._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return client


def _tool_reply(records: list[dict]) -> httpx.Response:
    envelope = {
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{"type": "text", "text": json.dumps(records)}],
            "isError": False,
        },
    }
    return httpx.Response(200, json=envelope)


def test_service_graph_maps_shared_infrastructure() -> None:
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["payload"] = json.loads(request.content)
        return _tool_reply(
            [
                {
                    "resource_type": "spanner_database",
                    "resource_identifier": "apex-instance/apex-db",
                    "services": ["svc-a", "svc-b", "svc-c"],
                },
                {
                    "resource_type": "pubsub_topic",
                    "resource_identifier": "alert-events",
                    "services": ["svc-a", "svc-b", "svc-c"],
                },
            ]
        )

    client = _make_graph_client(handler)
    candidates = asyncio.run(
        client.get_shared_infrastructure(["svc-a", "svc-b", "svc-c"], min_services=3)
    )

    payload = captured["payload"]
    assert payload["method"] == "tools/call"
    assert payload["params"]["name"] == "get_shared_infrastructure"
    assert payload["params"]["arguments"] == {
        "service_names": ["svc-a", "svc-b", "svc-c"],
        "min_services": 3,
    }
    assert candidates == [
        models.CorrelationCandidate(
            resource_type="spanner_database",
            resource_identifier="apex-instance/apex-db",
            service_names=["svc-a", "svc-b", "svc-c"],
        ),
        models.CorrelationCandidate(
            resource_type="pubsub_topic",
            resource_identifier="alert-events",
            service_names=["svc-a", "svc-b", "svc-c"],
        ),
    ]


def test_service_graph_parses_sse_stream() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        envelope = {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(
                            [
                                {
                                    "resource_type": "gcs_bucket",
                                    "resource_identifier": "apex-artifacts",
                                    "services": ["svc-a", "svc-b", "svc-c"],
                                }
                            ]
                        ),
                    }
                ],
                "isError": False,
            },
        }
        body = f"event: message\ndata: {json.dumps(envelope)}\n\n"
        return httpx.Response(
            200, text=body, headers={"content-type": "text/event-stream"}
        )

    client = _make_graph_client(handler)
    candidates = asyncio.run(
        client.get_shared_infrastructure(["svc-a", "svc-b", "svc-c"])
    )

    assert candidates == [
        models.CorrelationCandidate(
            resource_type="gcs_bucket",
            resource_identifier="apex-artifacts",
            service_names=["svc-a", "svc-b", "svc-c"],
        )
    ]


def test_service_graph_transport_error_degrades() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    client = _make_graph_client(handler)

    with pytest.raises(ports.ServiceGraphUnavailableError):
        asyncio.run(client.get_shared_infrastructure(["svc-a", "svc-b", "svc-c"]))


def test_service_graph_http_error_degrades() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="unavailable")

    client = _make_graph_client(handler)

    with pytest.raises(ports.ServiceGraphUnavailableError):
        asyncio.run(client.get_shared_infrastructure(["svc-a", "svc-b", "svc-c"]))


def test_service_graph_jsonrpc_error_degrades() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        envelope = {
            "jsonrpc": "2.0",
            "id": 1,
            "error": {"code": -32603, "message": "internal error"},
        }
        return httpx.Response(200, json=envelope)

    client = _make_graph_client(handler)

    with pytest.raises(ports.ServiceGraphUnavailableError):
        asyncio.run(client.get_shared_infrastructure(["svc-a", "svc-b", "svc-c"]))
