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
from app.core.background_engine import intel_sync_loop, monitor_loop, report_schedules_loop, scan_schedules_loop, supervise_worker
from app.core.config import settings
from app.core.logging_config import setup_logging

setup_logging()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    stop_event = asyncio.Event()
    tasks = [
        asyncio.create_task(supervise_worker("intel_sync", intel_sync_loop, stop_event)),
        asyncio.create_task(supervise_worker("scan_scheduler", scan_schedules_loop, stop_event, poll_seconds=15)),
        asyncio.create_task(supervise_worker("monitor", monitor_loop, stop_event)),
        asyncio.create_task(supervise_worker("report_scheduler", report_schedules_loop, stop_event, poll_seconds=60)),
    ]
    try:
        yield
    finally:
        stop_event.set()
        await asyncio.gather(*tasks, return_exceptions=True)


app = FastAPI(title=settings.APP_NAME, version=settings.APP_VERSION, lifespan=lifespan)
app.include_router(api_router)
