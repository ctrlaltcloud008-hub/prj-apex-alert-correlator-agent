"""GCP adapters for the Alert Correlator's non-Spanner boundaries.

Classification persistence now lives in the Investigation Store library
(``investigation_store.CorrelatorRepository``); this module keeps the Cloud
Tasks Orchestrator scheduler, the Pub/Sub audit publisher, and the service-graph
MCP client. A transient failure raises
:class:`ports.DownstreamUnavailableError` so Cloud Tasks retries; an unavailable
service graph raises the softer :class:`ports.ServiceGraphUnavailableError` so
classification degrades instead of failing the task.
"""

import asyncio
import json

import httpx
from google.api_core import exceptions as google_exceptions
from google.cloud import pubsub_v1, tasks_v2

from alert_correlator import models, ports

_REQUEST_TIMEOUT = 5.0
_SERVICE_GRAPH_TOOL = "get_shared_infrastructure"


class CloudTasksOrchestratorScheduler:
    """Enqueues the single Orchestrator task created per new Investigation.

    Dispatches immediately (no ``schedule_time``). The task name is the
    deterministic ``investigate-{investigation_id}``, making re-dispatch of the
    same Investigation idempotent at the queue.
    """

    def __init__(
        self,
        *,
        project_id: str,
        location: str,
        queue: str,
        orchestrator_url: str,
        orchestrator_audience: str,
        service_account_email: str | None,
    ) -> None:
        self._client = tasks_v2.CloudTasksAsyncClient()
        self._project_id = project_id
        self._location = location
        self._queue = queue
        self._orchestrator_url = orchestrator_url
        self._orchestrator_audience = orchestrator_audience
        self._service_account_email = service_account_email

    async def schedule(self, task: models.OrchestratorTask) -> None:
        """Create the Cloud Task that invokes the Orchestrator for ``task``.

        Returns silently when a task with the same deterministic name already
        exists: a retry re-dispatching the same Investigation is harmless.
        """
        parent = self._client.queue_path(
            self._project_id, self._location, self._queue
        )
        request: dict[str, object] = {
            "http_method": tasks_v2.HttpMethod.POST,
            "url": self._orchestrator_url,
            "headers": {"Content-Type": "application/json"},
            "body": json.dumps(
                {
                    "task_type": task.task_type,
                    "investigation_id": task.investigation_id,
                    "priority": task.priority,
                },
                separators=(",", ":"),
            ).encode(),
        }
        if self._service_account_email:
            request["oidc_token"] = {
                "service_account_email": self._service_account_email,
                "audience": self._orchestrator_audience,
            }
        cloud_task = {
            "name": self._client.task_path(
                self._project_id,
                self._location,
                self._queue,
                task.task_name,
            ),
            "http_request": request,
        }
        try:
            await self._client.create_task(
                request={"parent": parent, "task": cloud_task},
                timeout=_REQUEST_TIMEOUT,
            )
        except google_exceptions.AlreadyExists:
            return
        except Exception as exc:
            raise ports.DownstreamUnavailableError(
                f"failed to schedule orchestrator task: {exc}"
            ) from exc


class PubSubEventPublisher:
    """Publishes Correlator audit events to a Pub/Sub topic."""

    def __init__(self, project_id: str, topic: str) -> None:
        self._client = pubsub_v1.PublisherClient()
        self._topic_path = self._client.topic_path(project_id, topic)

    async def publish(self, event: models.StoreEvent) -> None:
        """Publish ``event`` as JSON, keyed by its id and type attributes."""
        payload = event.model_dump_json().encode()
        try:
            future = self._client.publish(
                self._topic_path,
                payload,
                event_id=event.event_id,
                event_type=event.event_type,
            )
            await asyncio.to_thread(future.result, timeout=_REQUEST_TIMEOUT)
        except Exception as exc:
            raise ports.DownstreamUnavailableError(
                f"failed to publish correlator event: {exc}"
            ) from exc


class ServiceGraphMcpClient:
    """Calls the service-graph MCP's ``get_shared_infrastructure`` tool.

    The MCP is a FastMCP server over streamable HTTP, so a lookup is a single
    JSON-RPC ``tools/call``. Each returned object maps to one Correlation
    Candidate (a possible shared cause, never a diagnosed root cause). Any
    transport/HTTP/JSON-RPC/parse failure raises
    :class:`ports.ServiceGraphUnavailableError` so the Correlator degrades to
    independent Investigations.
    """

    def __init__(self, base_url: str) -> None:
        self._endpoint = base_url
        self._client = httpx.AsyncClient(timeout=_REQUEST_TIMEOUT)

    async def get_shared_infrastructure(
        self, service_names: list[str], min_services: int = 3
    ) -> list[models.CorrelationCandidate]:
        request = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": _SERVICE_GRAPH_TOOL,
                "arguments": {
                    "service_names": service_names,
                    "min_services": min_services,
                },
            },
        }
        try:
            response = await self._client.post(
                self._endpoint,
                json=request,
                headers={"Accept": "application/json, text/event-stream"},
            )
        except httpx.HTTPError as exc:
            raise ports.ServiceGraphUnavailableError(
                f"service-graph request failed: {exc}"
            ) from exc
        if response.status_code >= 400:
            raise ports.ServiceGraphUnavailableError(
                f"service-graph returned HTTP {response.status_code}"
            )
        records = self._tool_records(response)
        try:
            return [
                models.CorrelationCandidate(
                    resource_type=record["resource_type"],
                    resource_identifier=record["resource_identifier"],
                    service_names=list(record.get("services", [])),
                )
                for record in records
            ]
        except (KeyError, TypeError) as exc:
            raise ports.ServiceGraphUnavailableError(
                f"service-graph returned an unexpected candidate shape: {exc}"
            ) from exc

    @staticmethod
    def _tool_records(response: httpx.Response) -> list[dict[str, object]]:
        """Extract the tool's JSON array from a JSON-RPC ``tools/call`` reply."""
        try:
            envelope = _decode_jsonrpc(response)
        except (ValueError, json.JSONDecodeError) as exc:
            raise ports.ServiceGraphUnavailableError(
                f"service-graph returned an undecodable response: {exc}"
            ) from exc
        if "error" in envelope:
            raise ports.ServiceGraphUnavailableError(
                f"service-graph reported an error: {envelope['error']}"
            )
        result = envelope.get("result") or {}
        if result.get("isError"):
            raise ports.ServiceGraphUnavailableError(
                f"service-graph tool failed: {result.get('content')}"
            )
        texts = [
            block.get("text", "")
            for block in result.get("content", [])
            if block.get("type") == "text"
        ]
        if not texts:
            raise ports.ServiceGraphUnavailableError(
                "service-graph returned no tool content"
            )
        try:
            return json.loads(texts[0])
        except json.JSONDecodeError as exc:
            raise ports.ServiceGraphUnavailableError(
                f"service-graph returned unparsable tool content: {exc}"
            ) from exc


def _decode_jsonrpc(response: httpx.Response) -> dict[str, object]:
    """Decode a JSON-RPC envelope from a JSON or SSE streamable-HTTP reply."""
    content_type = response.headers.get("content-type", "")
    if "text/event-stream" in content_type:
        for line in response.text.splitlines():
            if line.startswith("data:"):
                return json.loads(line[len("data:") :].strip())
        raise ValueError("no data frame in SSE response")
    return response.json()
