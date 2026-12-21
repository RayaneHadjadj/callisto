"""Tableau de bord TEMPS RÉEL des actions des agents.

FastAPI + WebSocket : s'abonne au bus d'événements et pousse chaque action
(agent, outil, finding, job, capture) vers le navigateur en direct. Au
chargement, l'historique est rejoué ; ensuite tout arrive en flux.
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Callable

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse

from ..core.events import EventBus

_STATIC = Path(__file__).parent / "static"


def create_app(bus: EventBus, *, state_provider: Callable[[], dict] | None = None,
               title: str = "Callisto — suivi temps réel") -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        bus.bind_loop(asyncio.get_running_loop())
        yield

    app = FastAPI(title=title, lifespan=lifespan)

    @app.get("/", response_class=HTMLResponse)
    async def index():
        html = (_STATIC / "index.html").read_text(encoding="utf-8")
        return HTMLResponse(html.replace("{{TITLE}}", title))

    @app.get("/api/state")
    async def state():
        data = {"ok": True}
        if state_provider:
            try:
                data.update(state_provider())
            except Exception as e:  # pragma: no cover
                data["error"] = repr(e)
        return JSONResponse(data)

    @app.get("/api/events")
    async def events(after: int = 0, mission_id: str = ""):
        evs = bus.history(mission_id or None, after_seq=after)
        return JSONResponse({"events": [asdict(e) for e in evs]})

    @app.websocket("/ws")
    async def ws(sock: WebSocket):
        await sock.accept()
        q = bus.new_async_queue()
        try:
            # rejoue l'historique
            for e in bus.history():
                await sock.send_json(asdict(e))
            # flux en direct
            while True:
                e = await q.get()
                await sock.send_json(asdict(e))
        except WebSocketDisconnect:
            pass
        finally:
            bus.drop_async_queue(q)

    return app


def run_dashboard(bus: EventBus, *, state_provider: Callable[[], dict] | None = None,
                  host: str = "127.0.0.1", port: int = 8787) -> None:  # pragma: no cover
    import uvicorn
    app = create_app(bus, state_provider=state_provider)
    uvicorn.run(app, host=host, port=port, log_level="warning")
