from app.routers.investigations import router as investigations_router
from app.routers.uploads import router as uploads_router
from app.routers.entities import router as entities_router
from app.routers.events import router as events_router

__all__ = [
    "investigations_router",
    "uploads_router",
    "entities_router",
    "events_router",
]
