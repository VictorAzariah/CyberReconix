"""Base adapter abstractions, safe subprocess runner, and argument guardrails."""

from __future__ import annotations

import asyncio
import os
import shlex
import subprocess
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from app.core.task_engine import TaskContext, terminate_process_tree


@dataclass
class ToolInfo:
    name: str
    display_name: str
    mandatory: bool
    installed: bool
    executable_path: Optional[str] = None
    version: Optional[str] = None
    latest_known_version: str = ""
    update_available: bool = False
    compatible: bool = True
    compatibility_note: str = ""
    install_instructions: Dict[str, str] = field(default_factory=dict)


@dataclass
class ExecutionResult:
    command: List[str]
    command_str: str
    working_directory: str
    tool_version: str
    exit_code: int
    stdout: str
    stderr: str
    timed_out: bool = False


class UnsafeArgumentError(ValueError):
    """Raised when forbidden offensive/evasive/arbitrary flags are passed to an adapter."""


def format_command_display(args: List[str]) -> str:
    if os.name == "nt":
        return subprocess.list2cmdline(args)
    return shlex.join(args)


async def run_managed_subprocess(
    ctx: Optional[TaskContext],
    args: List[str],
    *,
    cwd: str,
    timeout_sec: float = 300.0,
    tool_version: str = "",
) -> ExecutionResult:
    """
    Execute a validated argument list without shell=True, stream output lines to task logs,
    enforce timeouts, and support cooperative pause/cancel/process-tree termination.
    """
    cmd_str = format_command_display(args)
    if ctx:
        ctx.update(executed_command=cmd_str, working_directory=cwd, tool_version=tool_version, status="running")
        ctx.log(f"Executing: {cmd_str}")

    proc = await asyncio.create_subprocess_exec(
        *args,
        cwd=cwd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    if ctx:
        ctx.register_process(proc)

    stdout_chunks: List[str] = []
    stderr_chunks: List[str] = []

    async def _read_stream(stream: Optional[asyncio.StreamReader], sink: List[str], level: str) -> None:
        if stream is None:
            return
        while True:
            line = await stream.readline()
            if not line:
                break
            text = line.decode("utf-8", errors="replace").rstrip("\r\n")
            sink.append(text)
            if ctx and text:
                ctx.log(text, level=level)

    timed_out = False
    try:
        read_tasks = asyncio.gather(
            _read_stream(proc.stdout, stdout_chunks, "INFO"),
            _read_stream(proc.stderr, stderr_chunks, "WARN"),
        )
        await asyncio.wait_for(asyncio.gather(read_tasks, proc.wait()), timeout=timeout_sec)
    except asyncio.TimeoutError:
        timed_out = True
        await terminate_process_tree(proc)
        if ctx:
            ctx.log(f"Subprocess timed out after {timeout_sec}s; process tree terminated.", level="ERROR")
    except asyncio.CancelledError:
        await terminate_process_tree(proc)
        raise
    finally:
        if ctx:
            ctx.unregister_process(proc)

    exit_code = proc.returncode if proc.returncode is not None else -1
    return ExecutionResult(
        command=args,
        command_str=cmd_str,
        working_directory=cwd,
        tool_version=tool_version,
        exit_code=exit_code,
        stdout="\n".join(stdout_chunks),
        stderr="\n".join(stderr_chunks),
        timed_out=timed_out,
    )


async def probe_version(executable: str, args: List[str] | None = None) -> Optional[str]:
    """Safely capture tool version output with short timeout."""
    cmd = [executable] + (args or ["--version"])
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, err = await asyncio.wait_for(proc.communicate(), timeout=5.0)
        text = (out or err).decode("utf-8", errors="replace").strip()
        first_line = text.splitlines()[0].strip() if text else ""
        return first_line[:120] if first_line else None
    except Exception:
        return None
