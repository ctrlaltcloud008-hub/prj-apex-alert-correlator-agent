set dotenv-load

project_id := "apex-494315"
region := "asia-south1"
registry := "asia-south1-docker.pkg.dev"
repo := "prj-apex-artifact-registry"
service := "prj-apex-alert-correlator"
sa := "ci-cd-98@apex-494315.iam.gserviceaccount.com"
image := registry + "/" + project_id + "/" + repo + "/" + service
git_sha := `git rev-parse --short HEAD`
migrations_dir := "schema"
spanner_instance := env_var_or_default("SPANNER_INSTANCE_ID", "apex-spanner-instance")
spanner_database := env_var_or_default("SPANNER_DATABASE_ID", "prj-apex-investigator")

default:
    @just --list

sync:
    uv sync --group dev

lint:
    uv run ruff check .

fmt-check:
    uv run ruff format --check .

fmt:
    uv run ruff format .

test:
    uv run pytest -q

check: lint fmt-check test

migrate-up:
    wrench migrate up \
    	--project {{ project_id }} \
    	--instance {{ spanner_instance }} \
    	--database {{ spanner_database }} \
    	--directory {{ migrations_dir }}

migrate-local:
    SPANNER_EMULATOR_HOST=localhost:9010 wrench migrate up \
    	--project test-project \
    	--instance test-instance \
    	--database test-database \
    	--directory {{ migrations_dir }}

migrate-check:
    wrench schema \
    	--directory {{ migrations_dir }} \
    	--output-dir /tmp/prj-apex-alert-correlator-schema-check

migrate-status:
    wrench migrate status \
    	--project {{ project_id }} \
    	--instance {{ spanner_instance }} \
    	--database {{ spanner_database }} \
    	--directory {{ migrations_dir }}

migrate-create name:
    wrench migrate create {{ name }} --directory {{ migrations_dir }}

docker-auth:
    gcloud auth configure-docker {{ registry }}

build tag="alert_correlator:latest":
    docker buildx build --platform=linux/amd64 --load -t {{ tag }} .

# Run the container locally with your Application Default Credentials mounted.
# Override adc=/path/to/creds.json if your ADC lives elsewhere.
run tag="alert_correlator:latest" adc="${HOME}/.config/gcloud/application_default_credentials.json":
    docker run -d --name alert_correlator -p 8095:8095 \
    	-v "{{ adc }}:/tmp/adc.json:ro" \
    	-e GOOGLE_APPLICATION_CREDENTIALS=/tmp/adc.json \
    	-e ENV=local \
    	-e GOOGLE_CLOUD_PROJECT \
    	{{ tag }}

push:
    docker buildx build --platform=linux/amd64 --push \
    	-t {{ image }}:{{ git_sha }} \
    	-t {{ image }}:latest \
    	.

# Deploy to Cloud Run. The correlation task endpoint is private: Cloud Tasks
# invokes it with an OIDC token, so the service is not publicly unauthenticated.
deploy: push
    #!/usr/bin/env bash
    set -euo pipefail
    test -n "${SPANNER_INSTANCE_ID:-}" || { echo "SPANNER_INSTANCE_ID is required" >&2; exit 1; }
    test -n "${SPANNER_DATABASE_ID:-}" || { echo "SPANNER_DATABASE_ID is required" >&2; exit 1; }
    test -n "${CORRELATION_TASKS_QUEUE:-}" || { echo "CORRELATION_TASKS_QUEUE is required" >&2; exit 1; }
    test -n "${ORCHESTRATOR_TASKS_QUEUE:-}" || { echo "ORCHESTRATOR_TASKS_QUEUE is required" >&2; exit 1; }
    test -n "${ORCHESTRATOR_URL:-}" || { echo "ORCHESTRATOR_URL is required" >&2; exit 1; }
    test -n "${ORCHESTRATOR_AUDIENCE:-}" || { echo "ORCHESTRATOR_AUDIENCE is required" >&2; exit 1; }
    test -n "${TASKS_SERVICE_ACCOUNT:-}" || { echo "TASKS_SERVICE_ACCOUNT is required" >&2; exit 1; }
    test -n "${INVESTIGATION_EVENTS_TOPIC:-}" || { echo "INVESTIGATION_EVENTS_TOPIC is required" >&2; exit 1; }
    test -n "${SERVICE_GRAPH_MCP_URL:-}" || { echo "SERVICE_GRAPH_MCP_URL is required" >&2; exit 1; }
    gcloud run deploy {{ service }} \
    	--image={{ image }}:{{ git_sha }} \
    	--project={{ project_id }} \
    	--region={{ region }} \
    	--platform=managed \
    	--port=8095 \
    	--no-allow-unauthenticated \
    	--service-account={{ sa }} \
    	--memory=512Mi --cpu=1 \
    	--min-instances=0 --max-instances=10 \
    	--concurrency=80 --timeout=300 \
    	--set-env-vars="^|^ENV=development|GOOGLE_CLOUD_PROJECT={{ project_id }}|SPANNER_PROJECT_ID={{ project_id }}|SPANNER_INSTANCE_ID=${SPANNER_INSTANCE_ID}|SPANNER_DATABASE_ID=${SPANNER_DATABASE_ID}|TASKS_PROJECT_ID={{ project_id }}|TASKS_LOCATION={{ region }}|ORCHESTRATOR_TASKS_QUEUE=${ORCHESTRATOR_TASKS_QUEUE}|ORCHESTRATOR_URL=${ORCHESTRATOR_URL}|ORCHESTRATOR_AUDIENCE=${ORCHESTRATOR_AUDIENCE}|TASKS_SERVICE_ACCOUNT=${TASKS_SERVICE_ACCOUNT}|EVENTS_PROJECT_ID={{ project_id }}|INVESTIGATION_EVENTS_TOPIC=${INVESTIGATION_EVENTS_TOPIC}|SERVICE_GRAPH_MCP_URL=${SERVICE_GRAPH_MCP_URL}"
    gcloud tasks queues update "${CORRELATION_TASKS_QUEUE}" \
    	--project={{ project_id }} \
    	--location={{ region }} \
    	--max-concurrent-dispatches=1
