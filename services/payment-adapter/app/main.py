from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import FastAPI, Request, Response

from .config import settings
from .db import close_pool, init_pool
from .routes import router

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_pool()
    try:
        yield
    finally:
        close_pool()


app = FastAPI(
    title="payment-adapter",
    version="1.0.0",
    lifespan=lifespan,
)


@app.middleware("http")
async def trace_id_middleware(request: Request, call_next):
    incoming = request.headers.get("X-Trace-Id", "").strip()
    if incoming.startswith("trc_") and len(incoming) <= 64:
        trace_id = incoming
    else:
        date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
        trace_id = f"trc_{date_part}_{uuid.uuid4().hex[:8]}"

    request.state.trace_id = trace_id
    response: Response = await call_next(request)
    response.headers["X-Trace-Id"] = trace_id
    response.headers["X-Security-Mode"] = settings.security_mode
    return response


app.include_router(router)
