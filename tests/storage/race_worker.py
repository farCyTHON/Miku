"""Standalone worker module for the cross-process race test.

Kept import-free of the tests package so multiprocessing spawn children can
re-import it once ``tests/storage`` is on ``sys.path`` (pytest uses
``--import-mode=importlib``, so test modules themselves are not re-importable).
"""

import contextlib
import sqlite3
from multiprocessing.queues import Queue


def race_conditional_update(db_path: str, permit_id: str, queue: Queue) -> None:
    """Race the ISSUED→REDEEMING conditional update over a raw connection.

    The point: even if the single-instance lock were bypassed, BEGIN IMMEDIATE
    plus the conditional UPDATE admit exactly one winner.
    """
    conn = sqlite3.connect(db_path, timeout=10.0)
    try:
        conn.execute("BEGIN IMMEDIATE")
        cursor = conn.execute(
            "UPDATE permits SET state = 'REDEEMING', state_changed_at = 1"
            " WHERE permit_id = ? AND state = 'ISSUED'",
            (permit_id,),
        )
        queue.put("won" if cursor.rowcount == 1 else "lost")
        conn.execute("COMMIT")
    except sqlite3.Error as err:
        with contextlib.suppress(sqlite3.Error):
            conn.execute("ROLLBACK")
        queue.put("error:" + type(err).__name__)
    finally:
        conn.close()
