"""Mantiene despierto el servicio en hostings que lo duermen sin tráfico (Render free).

Render duerme los web services gratuitos tras 15 min sin peticiones entrantes. Una
petición periódica a la URL pública lo evita. Tiene que ser la URL pública: una a
localhost no pasa por el proxy de Render y no cuenta como tráfico.

URL: `KEEP_ALIVE_URL` o, si está vacía, `RENDER_EXTERNAL_URL` (Render la define sola).
Sin ninguna de las dos (local, tests, Docker) o con `KEEP_ALIVE_INTERVAL=0`, no hace nada.
"""

from __future__ import annotations

import asyncio
import logging
import os
import urllib.request

from app.core.config import settings

logger = logging.getLogger("app.keep_alive")

_TIMEOUT = 30  # s; el primer arranque tras dormir puede tardar


def keep_alive_url() -> str | None:
    """URL a la que hacer ping, o None si el keep-alive está desactivado."""
    if settings.KEEP_ALIVE_INTERVAL <= 0:
        return None
    base = (settings.KEEP_ALIVE_URL or os.environ.get("RENDER_EXTERNAL_URL", "")).strip()
    if not base:
        return None
    # Solo http(s): urllib también abriría file:// u otros esquemas.
    if not base.startswith(("https://", "http://")):
        logger.warning("keep-alive desactivado: URL no http(s): %r", base)
        return None
    return base.rstrip("/") + "/health/live"


def _ping(url: str) -> int:
    # El esquema ya se validó en keep_alive_url() (solo http/https).
    request = urllib.request.Request(url, headers={"User-Agent": "keep-alive"})  # noqa: S310
    with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:  # noqa: S310
        return response.status


async def run(url: str, interval: float) -> None:
    """Bucle infinito: espera `interval` segundos y hace ping. Los fallos solo se registran."""
    while True:
        await asyncio.sleep(interval)
        try:
            status = await asyncio.to_thread(_ping, url)
            logger.debug("keep-alive %s -> %s", url, status)
        except Exception as exc:  # red caída, 5xx, timeout...: se reintenta en la siguiente vuelta
            logger.warning("keep-alive %s falló: %s", url, exc)


def start() -> asyncio.Task[None] | None:
    """Lanza el bucle en segundo plano si hay URL configurada."""
    url = keep_alive_url()
    if url is None:
        return None
    logger.info("keep-alive activo: GET %s cada %ss", url, settings.KEEP_ALIVE_INTERVAL)
    return asyncio.create_task(run(url, settings.KEEP_ALIVE_INTERVAL), name="keep-alive")
