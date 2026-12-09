"""Global and per-host token-bucket rate limiter and concurrency governor."""

from __future__ import annotations

import asyncio
import time
from collections import deque
from contextlib import asynccontextmanager
from typing import AsyncIterator, Dict, Optional


class HostRateGovernor:
    """
    Async global + per-host rate governor using smooth spacing and concurrency limits.
    """

    def __init__(self, global_rps: float = 5.0, max_concurrent_per_host: int = 2) -> None:
        self.global_rps = max(0.1, float(global_rps))
        self.max_concurrent_per_host = max(1, int(max_concurrent_per_host))
        self._lock = asyncio.Lock()
        self._last_global_ts = 0.0
        self._host_last_ts: Dict[str, float] = {}
        self._host_semaphores: Dict[str, asyncio.Semaphore] = {}
        self._recent_timestamps: deque[float] = deque(maxlen=200)

    def configure(self, global_rps: Optional[float] = None, max_concurrent_per_host: Optional[int] = None) -> None:
        if global_rps is not None:
            self.global_rps = max(0.1, float(global_rps))
        if max_concurrent_per_host is not None:
            self.max_concurrent_per_host = max(1, int(max_concurrent_per_host))

    def _get_semaphore(self, host: str) -> asyncio.Semaphore:
        sem = self._host_semaphores.get(host)
        if sem is None:
            sem = asyncio.Semaphore(self.max_concurrent_per_host)
            self._host_semaphores[host] = sem
        return sem

    async def acquire_token(self, host: str, per_host_rps: Optional[float] = None) -> None:
        host_key = host.lower().strip() or "default"
        eff_rps = min(self.global_rps, per_host_rps) if per_host_rps else self.global_rps
        eff_rps = max(0.1, eff_rps)
        min_interval = 1.0 / eff_rps
        global_interval = 1.0 / self.global_rps

        while True:
            async with self._lock:
                now = time.monotonic()
                wait_global = max(0.0, (self._last_global_ts + global_interval) - now)
                wait_host = max(0.0, (self._host_last_ts.get(host_key, 0.0) + min_interval) - now)
                delay = max(wait_global, wait_host)
                if delay <= 0.0005:
                    self._last_global_ts = now
                    self._host_last_ts[host_key] = now
                    self._recent_timestamps.append(now)
                    return
            await asyncio.sleep(delay)

    @asynccontextmanager
    async def throttle(self, host: str, per_host_rps: Optional[float] = None) -> AsyncIterator[None]:
        sem = self._get_semaphore(host.lower().strip() or "default")
        async with sem:
            await self.acquire_token(host, per_host_rps=per_host_rps)
            yield

    def current_observed_rps(self, window_sec: float = 5.0) -> float:
        now = time.monotonic()
        cutoff = now - window_sec
        count = sum(1 for ts in self._recent_timestamps if ts >= cutoff)
        return round(count / window_sec, 2)
