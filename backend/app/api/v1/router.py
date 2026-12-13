from fastapi import APIRouter

from app.api.v1.admin import router as admin_router
from app.api.v1.auth import router as auth_router
from app.api.v1.contracts import router as contracts_router
from app.api.v1.findings import router as findings_router
from app.api.v1.health import router as health_router
from app.api.v1.reports import router as reports_router
from app.api.v1.scans import router as scans_router
from app.api.v1.verify import router as verify_router

api_router = APIRouter()
api_router.include_router(health_router)
api_router.include_router(auth_router)
api_router.include_router(contracts_router)
api_router.include_router(scans_router)
api_router.include_router(findings_router)
api_router.include_router(reports_router)
api_router.include_router(verify_router)
api_router.include_router(admin_router)
