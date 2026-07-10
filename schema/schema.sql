CREATE TABLE SchemaMigrations (
  Version INT64 NOT NULL,
  Dirty BOOL NOT NULL,
) PRIMARY KEY(Version);

CREATE TABLE SchemaMigrationsHistory (
  Version INT64 NOT NULL,
  Dirty BOOL NOT NULL,
  Created TIMESTAMP NOT NULL OPTIONS (
    allow_commit_timestamp = true
  ),
  Modified TIMESTAMP NOT NULL OPTIONS (
    allow_commit_timestamp = true
  ),
) PRIMARY KEY(Version);

CREATE TABLE SchemaMigrationsLock (
  ID INT64,
  LockIdentifier STRING(200),
  Expiry TIMESTAMP,
) PRIMARY KEY(ID);

CREATE TABLE investigations (
  investigation_id STRING(36) NOT NULL,
  origin STRING(16) NOT NULL,
  status STRING(16) NOT NULL,
  severity STRING(16) NOT NULL,
  priority STRING(16) NOT NULL,
  correlation_mode STRING(24) NOT NULL,
  correlation_candidates JSON,
  orchestrator_dispatched_at TIMESTAMP,
  created_at TIMESTAMP NOT NULL,
  updated_at TIMESTAMP NOT NULL,
) PRIMARY KEY(investigation_id), ROW DELETION POLICY (OLDER_THAN(created_at, INTERVAL 90 DAY));

CREATE INDEX idx_investigation_status_created ON investigations(status, created_at);

CREATE TABLE investigation_events (
  investigation_id STRING(36) NOT NULL,
  event_id STRING(36) NOT NULL,
  event_type STRING(64) NOT NULL,
  occurred_at TIMESTAMP NOT NULL,
  payload JSON,
) PRIMARY KEY(investigation_id, event_id),
  INTERLEAVE IN PARENT investigations ON DELETE CASCADE;

CREATE TABLE correlator_outbox_events (
  event_id STRING(36) NOT NULL,
  investigation_id STRING(36),
  alert_record_id STRING(36),
  event_type STRING(64) NOT NULL,
  payload JSON NOT NULL,
  status STRING(16) NOT NULL,
  created_at TIMESTAMP NOT NULL,
  published_at TIMESTAMP,
) PRIMARY KEY(event_id), ROW DELETION POLICY (OLDER_THAN(created_at, INTERVAL 90 DAY));

CREATE INDEX idx_correlator_outbox_pending ON correlator_outbox_events(status, created_at);
