# API entrance, assembly FastAPI, middleware, routing

import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from .dependencies import get_api_config, db_connection
from .routers import (
    assets_router,
    statistics_router,
    topology_router,
    discovery_router
)

# Configuration log
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Connect to the library when starting. If it hangs, don't stop it from starting.
    # Start event
    logger.info("Starting up Asset Discovery API...")
    try:
        db_connection.connect()
        logger.info("Database connection established")
    except Exception as e:
        logger.error(f"Failed to connect to database: {e}")
        # Don't block startup, let requests be processed
    
    yield
    
    # close event
    logger.info("Shutting down Asset Discovery API...")
    db_connection.close()
    logger.info("Database connection closed")


def create_app() -> FastAPI:
    # Read configuration, build app, install middleware and routing
    # Get configuration
    config = get_api_config()
    
    # Create app
    app = FastAPI(
        title="虚拟资产发现 API",
        description="被动看流量 + 主动补数据，凑合用的资产清单接口",
        version="1.0.0",
        docs_url="/docs",
        redoc_url=None,
        lifespan=lifespan
    )
    
    # Fully open across domains
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.get("cors_origins", ["*"]),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    
    # Add request log middleware
    @app.middleware("http")
    async def log_requests(request: Request, call_next):
        start_time = time.time()
        
        # Logging request
        logger.info(f"{request.method} {request.url.path}")
        
        response = await call_next(request)
        
        # Record response time
        duration = time.time() - start_time
        logger.info(
            f"{request.method} {request.url.path} "
            f"- {response.status_code} ({duration:.3f}s)"
        )
        
        # Add response header
        response.headers["X-Response-Time"] = f"{duration:.3f}s"
        
        return response
    
    # Add global exception handling
    @app.exception_handler(Exception)
    async def global_exception_handler(request: Request, exc: Exception):
        # If there is no catch error, log it and return 500
        logger.error(f"Unhandled exception: {exc}", exc_info=True)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "success": False,
                "error_code": "INTERNAL_ERROR",
                "message": "An unexpected error occurred",
                "timestamp": time.time()
            }
        )
    
    # Register route
    app.include_router(assets_router, prefix="/api/v1")
    app.include_router(statistics_router, prefix="/api/v1")
    app.include_router(topology_router, prefix="/api/v1")
    app.include_router(discovery_router, prefix="/api/v1")
    
    # root route
    @app.get("/", tags=["Root"])
    async def root():
        return {
            "name": "Virtual Asset Discovery API",
            "version": "1.0.0",
            "docs": "/docs",
            "health": "/health"
        }
    
    # health check
    @app.get("/health", tags=["Health"])
    async def health_check():
        try:
            # Check database connection
            db_connection.get_client()
            db_status = "connected"
        except Exception as e:
            db_status = f"disconnected: {str(e)}"
        
        return {
            "status": "healthy" if db_status == "connected" else "unhealthy",
            "database": db_status,
            "timestamp": time.time()
        }
    
    # /docs, openapi.json FastAPI manages it yourself
    
    # API information
    @app.get("/api/v1/info", tags=["Info"])
    async def api_info():
        return {
            "name": "Virtual Asset Discovery API",
            "version": "1.0.0",
            "endpoints": {
                "assets": "/api/v1/assets",
                "statistics": "/api/v1/statistics",
                "topology": "/api/v1/topology",
                "discovery": "/api/v1/discovery"
            },
            "features": [
                "Asset CRUD operations",
                "Asset search and filtering",
                "Statistics and analytics",
                "Network topology visualization",
                "Discovery task management",
                "Real-time WebSocket updates"
            ]
        }
    
    logger.info("FastAPI application created successfully")
    
    return app


# Create application instance (for uvicorn)
app = create_app()


if __name__ == "__main__":
    import uvicorn
    
    config = get_api_config()
    
    uvicorn.run(
        "src.api.main:app",
        host=config.get("host", "0.0.0.0"),
        port=config.get("port", 8000),
        reload=True,
        log_level="info"
    )
