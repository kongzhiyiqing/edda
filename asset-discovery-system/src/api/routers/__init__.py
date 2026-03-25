# API routing module

from .assets import router as assets_router
from .statistics import router as statistics_router
from .topology import router as topology_router
from .discovery import router as discovery_router

__all__ = [
    "assets_router",
    "statistics_router",
    "topology_router",
    "discovery_router",
]
