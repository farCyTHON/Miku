-- Migration 0001: initial durable store schema (M4.1, spec section 8.3).
-- Applied inside one BEGIN IMMEDIATE transaction. Edge tables are seeded by the
-- migrator directly from the domain transition constants, never from SQL literals.

CREATE TABLE schema_migrations (
  version INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  script_sha256 TEXT NOT NULL,
  applied_at INTEGER NOT NULL
) STRICT;

CREATE TABLE store_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
) STRICT;

CREATE TABLE boots (
  boot_id TEXT PRIMARY KEY,
  started_at INTEGER NOT NULL,
  ended_at INTEGER,
  gateway_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  workspace_instance_id TEXT NOT NULL,
  policy_revision TEXT NOT NULL,
  tool_set_fingerprint TEXT NOT NULL,
  miku_version TEXT NOT NULL,
  mcp_version TEXT NOT NULL
) STRICT;

CREATE TABLE workspace_registry (
  workspace_id TEXT PRIMARY KEY,
  workspace_instance_id TEXT NOT NULL,
  root_path TEXT NOT NULL,
  first_seen_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL
) STRICT;

CREATE TABLE tool_fingerprints (
  boot_id TEXT NOT NULL REFERENCES boots(boot_id),
  tool TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  PRIMARY KEY (boot_id, tool)
) STRICT;

CREATE TABLE operators (
  operator_id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  roles INTEGER NOT NULL CHECK (roles BETWEEN 1 AND 15),
  credential_hash TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL,
  disabled_at INTEGER
) STRICT;

CREATE TABLE operator_sessions (
  session_hash TEXT PRIMARY KEY,
  operator_id TEXT NOT NULL REFERENCES operators(operator_id),
  boot_id TEXT NOT NULL REFERENCES boots(boot_id),
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER
) STRICT;

CREATE TABLE approval_requests (
  approval_id TEXT PRIMARY KEY,
  boot_id TEXT NOT NULL REFERENCES boots(boot_id),
  origin_request_id TEXT NOT NULL UNIQUE,
  intent_hash TEXT NOT NULL,
  intent_mj1 BLOB NOT NULL,
  gateway_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  workspace_instance_id TEXT NOT NULL,
  tool TEXT NOT NULL CHECK (tool = 'write_file'),
  resource_kind TEXT NOT NULL,
  resource_path TEXT NOT NULL,
  resource_path_key TEXT NOT NULL,
  policy_revision TEXT NOT NULL,
  tool_fingerprint TEXT NOT NULL,
  tool_set_fingerprint TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  content_bytes INTEGER NOT NULL CHECK (content_bytes >= 0),
  state TEXT NOT NULL CHECK (state IN
    ('PENDING_APPROVAL','APPROVED','REJECTED','EXPIRED','CANCELLED')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  decided_at INTEGER,
  decided_by TEXT REFERENCES operators(operator_id),
  reason_code TEXT,
  CHECK (expires_at = created_at + 240000),
  CHECK ((state IN ('APPROVED','REJECTED')) = (decided_at IS NOT NULL))
) STRICT;
CREATE UNIQUE INDEX one_pending_per_intent ON approval_requests(session_id, intent_hash)
  WHERE state = 'PENDING_APPROVAL';
CREATE INDEX approvals_by_state ON approval_requests(state, expires_at);

CREATE TABLE pending_contents (
  approval_id TEXT PRIMARY KEY REFERENCES approval_requests(approval_id),
  content BLOB NOT NULL,
  content_sha256 TEXT NOT NULL
) STRICT;

CREATE TABLE permits (
  permit_id TEXT PRIMARY KEY,
  approval_id TEXT NOT NULL UNIQUE REFERENCES approval_requests(approval_id),
  boot_id TEXT NOT NULL REFERENCES boots(boot_id),
  intent_hash TEXT NOT NULL,
  binding_digest TEXT NOT NULL UNIQUE,
  secret_hash TEXT NOT NULL UNIQUE,
  gateway_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  session_id TEXT NOT NULL,
  workspace_id TEXT NOT NULL,
  workspace_instance_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  tool_fingerprint TEXT NOT NULL,
  tool_set_fingerprint TEXT NOT NULL,
  policy_revision TEXT NOT NULL,
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN
    ('ISSUED','REDEEMING','COMMITTED','FAILED','INDETERMINATE','EXPIRED','REVOKED')),
  state_changed_at INTEGER NOT NULL,
  terminal_reason TEXT,
  CHECK (expires_at = issued_at + 120000)
) STRICT;
CREATE UNIQUE INDEX one_active_permit_per_intent ON permits(session_id, intent_hash)
  WHERE state IN ('ISSUED', 'REDEEMING');
CREATE INDEX permits_by_state ON permits(state, expires_at);

CREATE TABLE execution_attempts (
  attempt_id TEXT PRIMARY KEY,
  permit_id TEXT NOT NULL UNIQUE REFERENCES permits(permit_id),
  request_id TEXT NOT NULL UNIQUE,
  phase TEXT NOT NULL CHECK (phase IN ('RESERVED','COMMIT_ISSUED','DONE')),
  parent_path TEXT NOT NULL,
  target_name TEXT NOT NULL,
  staging_name TEXT NOT NULL UNIQUE,
  staging_file_id TEXT,
  outcome TEXT CHECK (outcome IN ('COMMITTED','FAILED','INDETERMINATE')),
  outcome_source TEXT CHECK (outcome_source IN ('live','recovery')),
  error_code TEXT,
  started_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  CHECK ((phase = 'DONE') = (outcome IS NOT NULL))
) STRICT;

CREATE TABLE permit_state_edges (
  from_state TEXT NOT NULL,
  to_state TEXT NOT NULL,
  PRIMARY KEY (from_state, to_state)
) STRICT;
CREATE TABLE approval_state_edges (
  from_state TEXT NOT NULL,
  to_state TEXT NOT NULL,
  PRIMARY KEY (from_state, to_state)
) STRICT;
CREATE TABLE attempt_phase_edges (
  from_state TEXT NOT NULL,
  to_state TEXT NOT NULL,
  PRIMARY KEY (from_state, to_state)
) STRICT;

CREATE TABLE audit_events (
  seq INTEGER PRIMARY KEY,
  event_id TEXT NOT NULL UNIQUE,
  at INTEGER NOT NULL,
  boot_id TEXT NOT NULL,
  event_type TEXT NOT NULL CHECK (event_type IN (
    'boot_started','boot_stopped','recovery_started','recovery_completed',
    'workspace_instance_registered','workspace_instance_mismatch',
    'tool_fingerprints_verified','tool_fingerprint_mismatch',
    'request_received','request_rejected','policy_decided','policy_revision_mismatch',
    'approval_requested','approval_request_deduplicated','approval_queue_full',
    'approval_granted','approval_rejected','approval_expired','approval_cancelled',
    'permit_issued','permit_reserved','permit_unavailable','permit_expired',
    'permit_revoked','revoke_too_late','commit_issued','execution_committed',
    'execution_failed','execution_indeterminate','attempt_annotated',
    'staging_orphan_found','staging_orphan_deleted','operator_login_succeeded',
    'operator_login_failed','operator_logout','operator_session_expired',
    'operator_access_denied','audit_verified')),
  actor_kind TEXT NOT NULL CHECK (actor_kind IN ('executor','operator','system','recovery')),
  actor_id TEXT,
  approval_id TEXT,
  permit_id TEXT,
  request_id TEXT,
  payload_mj1 BLOB NOT NULL,
  prev_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL UNIQUE
) STRICT;
CREATE INDEX audit_by_permit ON audit_events(permit_id);
CREATE INDEX audit_by_approval ON audit_events(approval_id);

CREATE TABLE permit_transitions (
  seq INTEGER PRIMARY KEY,
  permit_id TEXT NOT NULL REFERENCES permits(permit_id),
  from_state TEXT,
  to_state TEXT NOT NULL,
  at INTEGER NOT NULL,
  actor_kind TEXT NOT NULL CHECK (actor_kind IN ('executor','operator','system','recovery')),
  actor_id TEXT,
  reason TEXT,
  audit_seq INTEGER NOT NULL UNIQUE REFERENCES audit_events(seq)
) STRICT;

-- --- Initial-state and row-creation guards -------------------------------------

CREATE TRIGGER approvals_initial_state BEFORE INSERT ON approval_requests
WHEN NEW.state IS NOT 'PENDING_APPROVAL'
BEGIN SELECT RAISE(ABORT, 'illegal_initial_state'); END;

CREATE TRIGGER permits_initial_state BEFORE INSERT ON permits
WHEN NEW.state IS NOT 'ISSUED'
BEGIN SELECT RAISE(ABORT, 'illegal_initial_state'); END;

-- A permit may only be created for an APPROVED approval whose binding fields it
-- restates exactly. This is defense in depth behind the M4.3 approval transaction.
CREATE TRIGGER permits_consistent_with_approval BEFORE INSERT ON permits
WHEN NOT EXISTS (
  SELECT 1 FROM approval_requests a
  WHERE a.approval_id = NEW.approval_id
    AND a.state = 'APPROVED'
    AND a.boot_id = NEW.boot_id
    AND a.intent_hash = NEW.intent_hash
    AND a.gateway_id = NEW.gateway_id
    AND a.agent_id = NEW.agent_id
    AND a.session_id = NEW.session_id
    AND a.workspace_id = NEW.workspace_id
    AND a.workspace_instance_id = NEW.workspace_instance_id
    AND a.tool = NEW.tool
    AND a.tool_fingerprint = NEW.tool_fingerprint
    AND a.tool_set_fingerprint = NEW.tool_set_fingerprint
    AND a.policy_revision = NEW.policy_revision)
BEGIN SELECT RAISE(ABORT, 'permit_approval_mismatch'); END;

CREATE TRIGGER attempts_initial_state BEFORE INSERT ON execution_attempts
WHEN NEW.phase IS NOT 'RESERVED'
  OR NEW.outcome IS NOT NULL
  OR NEW.outcome_source IS NOT NULL
  OR NEW.staging_file_id IS NOT NULL
  OR NOT EXISTS (SELECT 1 FROM permits p
                 WHERE p.permit_id = NEW.permit_id AND p.state = 'REDEEMING')
BEGIN SELECT RAISE(ABORT, 'illegal_attempt_insert'); END;

-- --- State-machine edge enforcement ---------------------------------------------

CREATE TRIGGER permits_state_guard BEFORE UPDATE OF state ON permits
WHEN NOT EXISTS (SELECT 1 FROM permit_state_edges
                 WHERE from_state = OLD.state AND to_state = NEW.state)
BEGIN SELECT RAISE(ABORT, 'illegal_permit_transition'); END;

CREATE TRIGGER approvals_state_guard BEFORE UPDATE OF state ON approval_requests
WHEN NOT EXISTS (SELECT 1 FROM approval_state_edges
                 WHERE from_state = OLD.state AND to_state = NEW.state)
BEGIN SELECT RAISE(ABORT, 'illegal_approval_transition'); END;

CREATE TRIGGER attempts_phase_guard BEFORE UPDATE OF phase ON execution_attempts
WHEN NOT EXISTS (SELECT 1 FROM attempt_phase_edges
                 WHERE from_state = OLD.phase AND to_state = NEW.phase)
BEGIN SELECT RAISE(ABORT, 'illegal_attempt_transition'); END;

-- Terminal permit outcomes require the attempt to already carry the matching
-- outcome and DONE phase; revoking a REDEEMING permit requires the attempt to
-- already be DONE/FAILED with error 'revoked' (its phase never passed RESERVED).
CREATE TRIGGER permits_attempt_outcome_guard BEFORE UPDATE OF state ON permits
WHEN OLD.state = 'REDEEMING' AND NEW.state IN ('COMMITTED','FAILED','INDETERMINATE')
  AND NOT EXISTS (SELECT 1 FROM execution_attempts at
                  WHERE at.permit_id = NEW.permit_id
                    AND at.phase = 'DONE'
                    AND at.outcome = NEW.state)
BEGIN SELECT RAISE(ABORT, 'permit_attempt_inconsistent'); END;

CREATE TRIGGER permits_revoke_guard BEFORE UPDATE OF state ON permits
WHEN OLD.state = 'REDEEMING' AND NEW.state = 'REVOKED'
  AND NOT EXISTS (SELECT 1 FROM execution_attempts at
                  WHERE at.permit_id = NEW.permit_id
                    AND at.phase = 'DONE'
                    AND at.outcome = 'FAILED'
                    AND at.error_code = 'revoked')
BEGIN SELECT RAISE(ABORT, 'permit_attempt_inconsistent'); END;

-- --- Immutable columns ------------------------------------------------------------

CREATE TRIGGER permits_binding_immutable BEFORE UPDATE ON permits
WHEN NEW.permit_id IS NOT OLD.permit_id
  OR NEW.approval_id IS NOT OLD.approval_id
  OR NEW.boot_id IS NOT OLD.boot_id
  OR NEW.intent_hash IS NOT OLD.intent_hash
  OR NEW.binding_digest IS NOT OLD.binding_digest
  OR NEW.secret_hash IS NOT OLD.secret_hash
  OR NEW.gateway_id IS NOT OLD.gateway_id
  OR NEW.agent_id IS NOT OLD.agent_id
  OR NEW.session_id IS NOT OLD.session_id
  OR NEW.workspace_id IS NOT OLD.workspace_id
  OR NEW.workspace_instance_id IS NOT OLD.workspace_instance_id
  OR NEW.tool IS NOT OLD.tool
  OR NEW.tool_fingerprint IS NOT OLD.tool_fingerprint
  OR NEW.tool_set_fingerprint IS NOT OLD.tool_set_fingerprint
  OR NEW.policy_revision IS NOT OLD.policy_revision
  OR NEW.issued_at IS NOT OLD.issued_at
  OR NEW.expires_at IS NOT OLD.expires_at
BEGIN SELECT RAISE(ABORT, 'immutable_permit_field'); END;

CREATE TRIGGER approvals_binding_immutable BEFORE UPDATE ON approval_requests
WHEN NEW.approval_id IS NOT OLD.approval_id
  OR NEW.boot_id IS NOT OLD.boot_id
  OR NEW.origin_request_id IS NOT OLD.origin_request_id
  OR NEW.intent_hash IS NOT OLD.intent_hash
  OR NEW.intent_mj1 IS NOT OLD.intent_mj1
  OR NEW.gateway_id IS NOT OLD.gateway_id
  OR NEW.agent_id IS NOT OLD.agent_id
  OR NEW.session_id IS NOT OLD.session_id
  OR NEW.workspace_id IS NOT OLD.workspace_id
  OR NEW.workspace_instance_id IS NOT OLD.workspace_instance_id
  OR NEW.tool IS NOT OLD.tool
  OR NEW.resource_kind IS NOT OLD.resource_kind
  OR NEW.resource_path IS NOT OLD.resource_path
  OR NEW.resource_path_key IS NOT OLD.resource_path_key
  OR NEW.policy_revision IS NOT OLD.policy_revision
  OR NEW.tool_fingerprint IS NOT OLD.tool_fingerprint
  OR NEW.tool_set_fingerprint IS NOT OLD.tool_set_fingerprint
  OR NEW.content_sha256 IS NOT OLD.content_sha256
  OR NEW.content_bytes IS NOT OLD.content_bytes
  OR NEW.created_at IS NOT OLD.created_at
  OR NEW.expires_at IS NOT OLD.expires_at
BEGIN SELECT RAISE(ABORT, 'immutable_approval_field'); END;

CREATE TRIGGER attempts_identity_immutable BEFORE UPDATE ON execution_attempts
WHEN NEW.attempt_id IS NOT OLD.attempt_id
  OR NEW.permit_id IS NOT OLD.permit_id
  OR NEW.request_id IS NOT OLD.request_id
  OR NEW.parent_path IS NOT OLD.parent_path
  OR NEW.target_name IS NOT OLD.target_name
  OR NEW.staging_name IS NOT OLD.staging_name
  OR NEW.started_at IS NOT OLD.started_at
BEGIN SELECT RAISE(ABORT, 'immutable_attempt_field'); END;

CREATE TRIGGER attempts_file_id_write_once BEFORE UPDATE ON execution_attempts
WHEN OLD.staging_file_id IS NOT NULL
  AND NEW.staging_file_id IS NOT OLD.staging_file_id
BEGIN SELECT RAISE(ABORT, 'immutable_attempt_field'); END;

-- --- Append-only protections -------------------------------------------------------

CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_append_only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_append_only'); END;
CREATE TRIGGER audit_contiguous BEFORE INSERT ON audit_events
WHEN NEW.seq IS NOT (SELECT coalesce(max(seq), 0) + 1 FROM audit_events)
BEGIN SELECT RAISE(ABORT, 'audit_gap'); END;

CREATE TRIGGER transitions_no_update BEFORE UPDATE ON permit_transitions
BEGIN SELECT RAISE(ABORT, 'history_append_only'); END;
CREATE TRIGGER transitions_no_delete BEFORE DELETE ON permit_transitions
BEGIN SELECT RAISE(ABORT, 'history_append_only'); END;

CREATE TRIGGER approvals_no_delete BEFORE DELETE ON approval_requests
BEGIN SELECT RAISE(ABORT, 'rows_append_only'); END;
CREATE TRIGGER permits_no_delete BEFORE DELETE ON permits
BEGIN SELECT RAISE(ABORT, 'rows_append_only'); END;
CREATE TRIGGER attempts_no_delete BEFORE DELETE ON execution_attempts
BEGIN SELECT RAISE(ABORT, 'rows_append_only'); END;
CREATE TRIGGER boots_no_delete BEFORE DELETE ON boots
BEGIN SELECT RAISE(ABORT, 'rows_append_only'); END;
CREATE TRIGGER transitions_edge_tables_sealed_i BEFORE INSERT ON permit_state_edges
WHEN (SELECT value FROM store_meta WHERE key = 'edges_sealed') IS '1'
BEGIN SELECT RAISE(ABORT, 'edges_sealed'); END;
CREATE TRIGGER transitions_edge_tables_sealed_u BEFORE UPDATE ON permit_state_edges
WHEN (SELECT value FROM store_meta WHERE key = 'edges_sealed') IS '1'
BEGIN SELECT RAISE(ABORT, 'edges_sealed'); END;
CREATE TRIGGER transitions_edge_tables_sealed_d BEFORE DELETE ON permit_state_edges
WHEN (SELECT value FROM store_meta WHERE key = 'edges_sealed') IS '1'
BEGIN SELECT RAISE(ABORT, 'edges_sealed'); END;
CREATE TRIGGER approval_edge_tables_sealed_i BEFORE INSERT ON approval_state_edges
WHEN (SELECT value FROM store_meta WHERE key = 'edges_sealed') IS '1'
BEGIN SELECT RAISE(ABORT, 'edges_sealed'); END;
CREATE TRIGGER approval_edge_tables_sealed_u BEFORE UPDATE ON approval_state_edges
WHEN (SELECT value FROM store_meta WHERE key = 'edges_sealed') IS '1'
BEGIN SELECT RAISE(ABORT, 'edges_sealed'); END;
CREATE TRIGGER approval_edge_tables_sealed_d BEFORE DELETE ON approval_state_edges
WHEN (SELECT value FROM store_meta WHERE key = 'edges_sealed') IS '1'
BEGIN SELECT RAISE(ABORT, 'edges_sealed'); END;
CREATE TRIGGER attempt_edge_tables_sealed_i BEFORE INSERT ON attempt_phase_edges
WHEN (SELECT value FROM store_meta WHERE key = 'edges_sealed') IS '1'
BEGIN SELECT RAISE(ABORT, 'edges_sealed'); END;
CREATE TRIGGER attempt_edge_tables_sealed_u BEFORE UPDATE ON attempt_phase_edges
WHEN (SELECT value FROM store_meta WHERE key = 'edges_sealed') IS '1'
BEGIN SELECT RAISE(ABORT, 'edges_sealed'); END;
CREATE TRIGGER attempt_edge_tables_sealed_d BEFORE DELETE ON attempt_phase_edges
WHEN (SELECT value FROM store_meta WHERE key = 'edges_sealed') IS '1'
BEGIN SELECT RAISE(ABORT, 'edges_sealed'); END;

-- pending_contents is the only deletable table, and only once the approval has
-- left PENDING_APPROVAL and no active (ISSUED/REDEEMING) permit references it.
CREATE TRIGGER pending_content_delete_guard BEFORE DELETE ON pending_contents
WHEN NOT EXISTS (
  SELECT 1 FROM approval_requests a
  WHERE a.approval_id = OLD.approval_id
    AND a.state IN ('APPROVED','REJECTED','EXPIRED','CANCELLED'))
  OR EXISTS (SELECT 1 FROM permits p
             WHERE p.approval_id = OLD.approval_id
               AND p.state IN ('ISSUED','REDEEMING'))
BEGIN SELECT RAISE(ABORT, 'pending_content_still_live'); END;
