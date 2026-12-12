"""Keep-alive: resolución de la URL y bucle de ping (sin red)."""

from __future__ import annotations

import asyncio

import pytest

from app.core import keep_alive
from app.core.config import settings


@pytest.fixture
def cfg(monkeypatch):
    monkeypatch.delenv("RENDER_EXTERNAL_URL", raising=False)
    monkeypatch.setattr(settings, "KEEP_ALIVE_URL", "")
    monkeypatch.setattr(settings, "KEEP_ALIVE_INTERVAL", 600)
    return monkeypatch


def test_disabled_without_url(cfg):
    assert keep_alive.keep_alive_url() is None
    assert keep_alive.start() is None


def test_uses_render_external_url(cfg):
    cfg.setenv("RENDER_EXTERNAL_URL", "https://demo.onrender.com/")
    assert keep_alive.keep_alive_url() == "https://demo.onrender.com/health/live"


def test_explicit_url_wins(cfg):
    cfg.setenv("RENDER_EXTERNAL_URL", "https://demo.onrender.com")
    cfg.setattr(settings, "KEEP_ALIVE_URL", "https://api.example.com")
    assert keep_alive.keep_alive_url() == "https://api.example.com/health/live"


def test_interval_zero_disables(cfg):
    cfg.setenv("RENDER_EXTERNAL_URL", "https://demo.onrender.com")
    cfg.setattr(settings, "KEEP_ALIVE_INTERVAL", 0)
    assert keep_alive.keep_alive_url() is None


def test_rejects_non_http_scheme(cfg):
    cfg.setattr(settings, "KEEP_ALIVE_URL", "file:///etc/passwd")
    assert keep_alive.keep_alive_url() is None


async def test_loop_pings_and_survives_errors(cfg):
    calls: list[str] = []

    def fake_ping(url: str) -> int:
        calls.append(url)
        if len(calls) == 1:
            raise OSError("red caída")  # un fallo no detiene el bucle
        return 200

    cfg.setattr(keep_alive, "_ping", fake_ping)
    task = asyncio.create_task(keep_alive.run("https://x/health/live", 0.01))
    for _ in range(100):
        if len(calls) >= 3:
            break
        await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert len(calls) >= 3
