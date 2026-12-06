"""Protecciones para la versión pública: límite de uso, concurrencia y caché.

Todo vive en memoria y se pierde al reiniciar: no se guardan registros de quién
analizó qué. La IP solo se usa para contar pedidos y se descarta a la hora.
"""

from __future__ import annotations

import asyncio
import time
from collections import deque
from dataclasses import dataclass, field


@dataclass
class RateLimiter:
    """Ventana deslizante: como máximo `limit` pedidos cada `window` segundos por clave."""

    limit: int
    window: float
    _hits: dict[str, deque] = field(default_factory=dict)

    def check(self, key: str, now: float | None = None) -> float:
        """Registra un pedido. Devuelve 0 si se permite, o los segundos a esperar."""
        now = time.monotonic() if now is None else now
        q = self._hits.setdefault(key, deque())
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return round(self.window - (now - q[0]), 1)
        q.append(now)
        self._purge(now)
        return 0

    def _purge(self, now: float) -> None:
        if len(self._hits) > 10_000:  # que la memoria no crezca sin límite
            for k in [k for k, q in self._hits.items() if not q or now - q[-1] > self.window]:
                del self._hits[k]


@dataclass
class ResultCache:
    """Resultados recientes por dominio: evita volver a conectarse al mismo sitio."""

    ttl: float
    _items: dict[str, tuple[float, dict]] = field(default_factory=dict)

    def get(self, key: str, now: float | None = None) -> dict | None:
        now = time.monotonic() if now is None else now
        item = self._items.get(key)
        if item and now - item[0] <= self.ttl:
            return item[1]
        self._items.pop(key, None)
        return None

    def put(self, key: str, value: dict, now: float | None = None) -> None:
        now = time.monotonic() if now is None else now
        self._items[key] = (now, value)
        if len(self._items) > 500:
            for k in [k for k, (t, _) in self._items.items() if now - t > self.ttl]:
                del self._items[k]


class Busy(Exception):
    """Demasiados análisis en curso."""


class ConcurrencyGate:
    def __init__(self, limit: int):
        self._sem = asyncio.Semaphore(limit)

    async def __aenter__(self):
        if self._sem.locked():
            raise Busy
        await self._sem.acquire()
        return self

    async def __aexit__(self, *exc):
        self._sem.release()
