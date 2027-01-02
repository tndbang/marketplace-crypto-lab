import uuid
from datetime import datetime, timezone

from fastapi import FastAPI, Request

from app.routes import router

app = FastAPI(title="Marketplace Order Service", version="1.0.0")


@app.middleware("http")
async def trace_id_middleware(request: Request, call_next):
    incoming = request.headers.get("X-Trace-Id")
    if incoming and incoming.startswith("trc_"):
        trace_id = incoming
    else:
        date_part = datetime.now(timezone.utc).strftime("%Y%m%d")
        trace_id = f"trc_{date_part}_{uuid.uuid4().hex[:8]}"
    request.state.trace_id = trace_id
    response = await call_next(request)
    response.headers["X-Trace-Id"] = trace_id
    return response


app.include_router(router)

