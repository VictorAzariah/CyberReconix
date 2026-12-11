"""Unit tests for TaskEngine queuing, cancellation, emergency stop, and shutdown recovery."""

from __future__ import annotations

import asyncio
import sys

import pytest

from app.adapters.base import run_managed_subprocess
from app.core.database import Database
from app.core.task_engine import TaskContext


@pytest.mark.asyncio
async def test_task_cancellation_and_emergency_stop(isolated_container):
    te = isolated_container.task_engine
    te.set_max_ram_threshold(98.0)
    db = isolated_container.db

    with db.connection() as conn:
        conn.execute(
            "INSERT INTO projects (id, name, description, notes, created_at, updated_at) VALUES ('p1', 'P1', '', '', '2026-01-01', '2026-01-01')"
        )

    started = asyncio.Event()

    async def _long_runner(ctx: TaskContext):
        ctx.update(status="running", phase="sleeping_subprocess")
        started.set()
        res = await run_managed_subprocess(
            ctx,
            [sys.executable, "-c", "import time; time.sleep(30)"],
            cwd=".",
            timeout_sec=60.0,
        )
        return {"exit": res.exit_code}

    tid = te.submit_task(
        project_id="p1",
        mode="mode3_web",
        target="http://127.0.0.1:9999",
        tool="test_proc",
        operation="Subprocess Cancel Test",
        runner=_long_runner,
    )
    await asyncio.wait_for(started.wait(), timeout=8.0)
    await asyncio.sleep(0.25)

    stopped = await te.emergency_stop()
    assert stopped >= 1
    await asyncio.sleep(0.2)
    task = te.get_task(tid)
    assert task is not None
    assert task["status"] == "cancelled"
    assert task["finished_at"] is not None


def test_shutdown_recovery_marks_stale_tasks_failed(tmp_path):
    db_path = tmp_path / "recov.db"
    db = Database(db_path=db_path)
    with db.connection() as conn:
        conn.execute(
            "INSERT INTO projects (id, name, description, notes, created_at, updated_at) VALUES ('p1', 'P1', '', '', '2026-01-01', '2026-01-01')"
        )
        conn.execute(
            """
            INSERT INTO tasks (id, project_id, mode, target, tool, operation, status, created_at)
            VALUES ('t-stale', 'p1', 'mode1_ip', '127.0.0.1', 'nmap', 'Stale', 'running', '2026-01-01')
            """
        )
    recovered = db.recover_stale_tasks()
    assert recovered == 1
    with db.connection() as conn:
        row = conn.execute("SELECT status FROM tasks WHERE id = 't-stale'").fetchone()
    assert row["status"] == "failed"
