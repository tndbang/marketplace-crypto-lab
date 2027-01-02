from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from .routes import router
from .signer import key_manager


@asynccontextmanager
async def lifespan(_app: FastAPI):
    key_manager.init_keys()
    yield


app = FastAPI(
    title="psp-mock",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(router)
