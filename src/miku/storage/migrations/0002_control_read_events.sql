-- 0002: extend the closed audit event vocabulary with the two M4.3 types the
-- initial catalog lacked: control-plane successful-read summaries and audit
-- verification failure. SQLite cannot alter a CHECK constraint, so the
-- append-only table is rebuilt verbatim inside this one write transaction.
-- The migration runner disables foreign-key enforcement on this migration's
-- connection before the transaction begins (the pragma is a no-op inside one)
-- and verifies foreign_key_check before commit: DROP TABLE's implicit delete
-- is not deferred by defer_foreign_keys, so the connection-level procedure is
-- the only correct mechanism. No event is mutated, re-sequenced or dropped,
-- so the hash chain is preserved exactly.

CREATE TABLE audit_events_new (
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
    'operator_access_denied','audit_verified','control_read','audit_verify_failed')),
  actor_kind TEXT NOT NULL CHECK (actor_kind IN ('executor','operator','system','recovery')),
  actor_id TEXT,
  approval_id TEXT,
  permit_id TEXT,
  request_id TEXT,
  payload_mj1 BLOB NOT NULL,
  prev_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL UNIQUE
) STRICT;

INSERT INTO audit_events_new
  (seq, event_id, at, boot_id, event_type, actor_kind, actor_id, approval_id,
   permit_id, request_id, payload_mj1, prev_hash, event_hash)
SELECT seq, event_id, at, boot_id, event_type, actor_kind, actor_id, approval_id,
       permit_id, request_id, payload_mj1, prev_hash, event_hash FROM audit_events;

DROP TABLE audit_events;
ALTER TABLE audit_events_new RENAME TO audit_events;

CREATE INDEX audit_by_permit ON audit_events(permit_id);
CREATE INDEX audit_by_approval ON audit_events(approval_id);

CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_append_only'); END;
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_append_only'); END;
CREATE TRIGGER audit_contiguous BEFORE INSERT ON audit_events
WHEN NEW.seq IS NOT (SELECT coalesce(max(seq), 0) + 1 FROM audit_events)
BEGIN SELECT RAISE(ABORT, 'audit_gap'); END;
