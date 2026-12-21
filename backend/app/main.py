# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# FastAPI application entry point: creates the app, registers API routers and starts/stops
# background loops via lifespan.

import asyncio
from contextlib import asynccontextmanager
from fastapi import FastAPI
from app.api.router import api_router
from app.core.background_engine import intel_sync_loop, monitor_loop, report_schedules_loop, scan_schedules_loop
from app.core.config import settings


@asynccontextmanager
async def lifespan(_app: FastAPI):
    stop_event = asyncio.Event()
    tasks = [
        asyncio.create_task(intel_sync_loop(stop_event)),
        asyncio.create_task(scan_schedules_loop(stop_event, poll_seconds=15)),
        asyncio.create_task(monitor_loop(stop_event, poll_seconds=10)),
        asyncio.create_task(report_schedules_loop(stop_event, poll_seconds=60)),
    ]
    try:
        yield
    finally:
        stop_event.set()
        await asyncio.gather(*tasks, return_exceptions=True)


app = FastAPI(title=settings.APP_NAME, version=settings.APP_VERSION, lifespan=lifespan)
app.include_router(api_router)
