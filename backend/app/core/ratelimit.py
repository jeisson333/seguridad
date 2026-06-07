"""Limitador de tasa asíncrono sencillo (token-bucket simplificado).

Garantiza que el escaneo no supere ``max_requests_per_second`` peticiones
contra el objetivo, evitando degradar el servicio auditado.
"""

from __future__ import annotations

import asyncio
import time


class RateLimiter:
    def __init__(self, rate_per_second: float) -> None:
        self._min_interval = 1.0 / rate_per_second if rate_per_second > 0 else 0.0
        self._lock = asyncio.Lock()
        self._next_time = 0.0

    async def acquire(self) -> None:
        if self._min_interval <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            wait = self._next_time - now
            if wait > 0:
                await asyncio.sleep(wait)
                now = time.monotonic()
            self._next_time = max(now, self._next_time) + self._min_interval
