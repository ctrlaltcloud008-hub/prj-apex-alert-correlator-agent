import dataclasses
import os


@dataclasses.dataclass(frozen=True)
class Settings:
    environment: str
    correlation_delay_seconds: int
    correlation_window_seconds: int
    service_graph_mcp_url: str | None
    spanner_project_id: str | None
    spanner_instance_id: str | None
    spanner_database_id: str | None
    tasks_project_id: str | None
    tasks_location: str | None
    tasks_queue: str | None
    orchestrator_url: str | None
    orchestrator_audience: str | None
    tasks_service_account: str | None
    events_project_id: str | None
    events_topic: str | None

    @property
    def use_gcp(self) -> bool:
        return self.environment.lower() not in {"local", "test"}

    @classmethod
    def from_env(cls) -> Settings:
        project = os.getenv("GOOGLE_CLOUD_PROJECT")
        settings = cls(
            environment=os.getenv("ENV", "production"),
            correlation_delay_seconds=int(os.getenv("CORRELATION_DELAY_SECONDS", "70")),
            correlation_window_seconds=int(
                os.getenv("CORRELATION_WINDOW_SECONDS", "60")
            ),
            service_graph_mcp_url=os.getenv("SERVICE_GRAPH_MCP_URL"),
            spanner_project_id=os.getenv("SPANNER_PROJECT_ID", project),
            spanner_instance_id=os.getenv("SPANNER_INSTANCE_ID"),
            spanner_database_id=os.getenv("SPANNER_DATABASE_ID"),
            tasks_project_id=os.getenv("TASKS_PROJECT_ID", project),
            tasks_location=os.getenv("TASKS_LOCATION"),
            tasks_queue=os.getenv("ORCHESTRATOR_TASKS_QUEUE"),
            orchestrator_url=os.getenv("ORCHESTRATOR_URL"),
            orchestrator_audience=os.getenv("ORCHESTRATOR_AUDIENCE"),
            tasks_service_account=os.getenv("TASKS_SERVICE_ACCOUNT"),
            events_project_id=os.getenv("EVENTS_PROJECT_ID", project),
            events_topic=os.getenv("INVESTIGATION_EVENTS_TOPIC"),
        )
        if settings.correlation_window_seconds <= 0:
            raise ValueError("CORRELATION_WINDOW_SECONDS must be positive")
        if settings.use_gcp:
            required = {
                "SERVICE_GRAPH_MCP_URL": settings.service_graph_mcp_url,
                "SPANNER_PROJECT_ID": settings.spanner_project_id,
                "SPANNER_INSTANCE_ID": settings.spanner_instance_id,
                "SPANNER_DATABASE_ID": settings.spanner_database_id,
                "TASKS_PROJECT_ID": settings.tasks_project_id,
                "TASKS_LOCATION": settings.tasks_location,
                "ORCHESTRATOR_TASKS_QUEUE": settings.tasks_queue,
                "ORCHESTRATOR_URL": settings.orchestrator_url,
                "ORCHESTRATOR_AUDIENCE": settings.orchestrator_audience,
                "TASKS_SERVICE_ACCOUNT": settings.tasks_service_account,
                "EVENTS_PROJECT_ID": settings.events_project_id,
                "INVESTIGATION_EVENTS_TOPIC": settings.events_topic,
            }
            missing = [name for name, value in required.items() if not value]
            if missing:
                raise RuntimeError(
                    f"missing required production settings: {', '.join(missing)}"
                )
        return settings
