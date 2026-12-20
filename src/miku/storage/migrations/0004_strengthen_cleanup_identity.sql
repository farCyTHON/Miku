-- 0004 (M4.5 IF-1): strengthen `attempts_cleanup_id_unfinished_only`.
--
-- The migration-0003 version of the trigger evaluated only OLD.phase. Because
-- SQLite triggers observe the pre-statement row, a single UPDATE could perform
-- the terminal phase transition and the first cleanup-identity assignment in
-- one statement, leaving a DONE row carrying a cleanup identity. Production
-- repository code never performs such a combined write and no recovery decision
-- ever reads a finished row's cleanup identity, so this was a defense-in-depth
-- gap rather than a reachable vulnerability — but the schema should enforce the
-- intended invariant exactly: a cleanup identity may be established only while
-- the row is unfinished both before AND after the statement.
--
-- The migration is additive with respect to data: it drops and recreates one
-- trigger definition, touches no table, and therefore cannot affect the audit
-- chain, attempt rows, or any other state. Databases that already applied
-- migration 0003 converge to the identical final trigger; fresh databases apply
-- 0003 and then 0004 in the same batch.
--
-- Applied migration scripts are hash-verified immutable at startup, which is
-- why this correction is a new migration rather than an edit of 0003.

DROP TRIGGER attempts_cleanup_id_unfinished_only;

-- A cleanup identity may be established only while the attempt is unfinished
-- (RESERVED or COMMIT_ISSUED) both before and after the statement: a finished
-- attempt never acquires one, and no single statement may combine the first
-- assignment with the terminal transition.
CREATE TRIGGER attempts_cleanup_id_unfinished_only BEFORE UPDATE ON execution_attempts
WHEN OLD.cleanup_staging_file_id IS NULL
  AND NEW.cleanup_staging_file_id IS NOT NULL
  AND (OLD.phase NOT IN ('RESERVED', 'COMMIT_ISSUED')
       OR NEW.phase NOT IN ('RESERVED', 'COMMIT_ISSUED'))
BEGIN SELECT RAISE(ABORT, 'illegal_attempt_transition'); END;
