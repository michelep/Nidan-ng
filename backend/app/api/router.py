# Nidan.ng
# Author: Michele "o-zone@zerozone.it" Pinassi
# License: GPL3
#
# Aggregates and mounts all FastAPI routers into the main API router.

from fastapi import APIRouter

from app.api.acl_routes import acl_router
from app.api.agent_routes import agent_router
from app.api.auth_routes import auth_router
from app.api.me_routes import me_router
from app.api.routes import router as routes_router
from app.api.webhook_routes import webhook_router
from app.api.network_map_routes import network_map_router
from app.api.backup_routes import backup_router
from app.api.report_routes import report_router
from app.api.maintenance_routes import maintenance_router
from app.api.retention_routes import retention_router
from app.api.llm_routes import llm_router
from app.api.digest_routes import digest_router
from app.api.update_routes import update_router
from app.api.identity_routes import identity_router

api_router = APIRouter()
api_router.include_router(auth_router)
api_router.include_router(routes_router)
api_router.include_router(network_map_router)
api_router.include_router(backup_router)
api_router.include_router(report_router)
api_router.include_router(maintenance_router)
api_router.include_router(agent_router)
api_router.include_router(acl_router)
api_router.include_router(me_router)
api_router.include_router(webhook_router)
api_router.include_router(retention_router)
api_router.include_router(llm_router)
api_router.include_router(digest_router)
api_router.include_router(update_router)
api_router.include_router(identity_router)
