from fastapi import APIRouter

from app.auth.login import login_router
from app.auth.rbac import rbac_router
from app.auth.refresh import refresh_router
from app.auth.register import register_router

auth_router = APIRouter(prefix="/auth")
auth_router.include_router(register_router)
auth_router.include_router(login_router)
auth_router.include_router(refresh_router)
auth_router.include_router(rbac_router)

__all__ = ["auth_router"]
