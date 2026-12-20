-- 0003 (M4.5 RA-2): separate the recovery cleanup identity from the commit-gate
-- identity. `staging_file_id` keeps its specified meaning exactly: the verified
-- staging identity F recorded by the commit gate (P5). The startup-recovery
-- write-ahead deletion intent records the identity of the exact staging object it
-- verified in this new column instead, in the same transaction as its
-- `staging_deletion_intended` audit annotation.
--
-- ADD COLUMN does not rebuild or touch audit_events; the RA-1 migration batch
-- still proves the audit chain's count and head hash are unchanged before COMMIT.
-- Existing rows receive NULL: no prior attempt ever carried a cleanup identity.

ALTER TABLE execution_attempts ADD COLUMN cleanup_staging_file_id TEXT;

-- A new attempt never starts with a cleanup identity.
CREATE TRIGGER attempts_cleanup_id_initial BEFORE INSERT ON execution_attempts
WHEN NEW.cleanup_staging_file_id IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'illegal_attempt_insert'); END;

-- Write-once: once established it can never change, including back to NULL.
CREATE TRIGGER attempts_cleanup_id_write_once BEFORE UPDATE ON execution_attempts
WHEN OLD.cleanup_staging_file_id IS NOT NULL
  AND NEW.cleanup_staging_file_id IS NOT OLD.cleanup_staging_file_id
BEGIN SELECT RAISE(ABORT, 'immutable_attempt_field'); END;

-- It can be established only while the attempt is unfinished (RESERVED or
-- COMMIT_ISSUED); a finished attempt never acquires a cleanup identity.
CREATE TRIGGER attempts_cleanup_id_unfinished_only BEFORE UPDATE ON execution_attempts
WHEN OLD.cleanup_staging_file_id IS NULL
  AND NEW.cleanup_staging_file_id IS NOT NULL
  AND OLD.phase NOT IN ('RESERVED', 'COMMIT_ISSUED')
BEGIN SELECT RAISE(ABORT, 'illegal_attempt_transition'); END;

-- Whenever both identities exist they must be the same object: a COMMIT_ISSUED
-- cleanup may only target the file the commit gate recorded, and a commit-gate
-- identity can never disagree with an established cleanup identity.
CREATE TRIGGER attempts_cleanup_id_matches_commit_gate BEFORE UPDATE ON execution_attempts
WHEN NEW.cleanup_staging_file_id IS NOT NULL
  AND NEW.staging_file_id IS NOT NULL
  AND NEW.cleanup_staging_file_id IS NOT NEW.staging_file_id
BEGIN SELECT RAISE(ABORT, 'attempt_identity_conflict'); END;
