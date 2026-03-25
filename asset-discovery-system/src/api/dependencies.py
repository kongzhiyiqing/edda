# Dependency injection: Neo4j, optional authentication, AssetService

import logging
import os
from typing import Generator, Optional, List, Dict, Any
from functools import lru_cache

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

# Import warehouse client
from ..repository.neo4j_client import Neo4jClient
from ..repository.models import Asset

# Configuration log
logger = logging.getLogger(__name__)

# security plan
security = HTTPBearer(auto_error=False)


class DatabaseConnection:
    # Singleton package with a layer of Neo4jClient, lazy connection
    
    def __init__(self):
        self._client: Optional[Neo4jClient] = None
        self._config = {
            "uri": os.environ.get("NEO4J_URI", "bolt://localhost:7687"),
            "username": os.environ.get("NEO4J_USERNAME", "neo4j"),
            "password": os.environ.get("NEO4J_PASSWORD", "password"),
            "database": os.environ.get("NEO4J_DATABASE", "neo4j")
        }
    
    def connect(self) -> Neo4jClient:
        if self._client is None:
            self._client = Neo4jClient(
                uri=self._config["uri"],
                username=self._config["username"],
                password=self._config["password"],
                database=self._config["database"]
            )
            if not self._client.connect():
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="Database connection failed"
                )
        return self._client
    
    def close(self):
        if self._client:
            self._client.close()
            self._client = None
    
    def get_client(self) -> Neo4jClient:
        return self.connect()


# Global connection instance
db_connection = DatabaseConnection()


def get_db_client() -> Generator[Neo4jClient, None, None]:
    # FastAPI Depends is used, and yield does not turn off the global connection at all.
    try:
        client = db_connection.get_client()
        yield client
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Database error: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Database error: {str(e)}"
        )


def get_optional_auth(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security)
) -> Optional[str]:
    # If you have the token, bring it with you and don’t take it down.
    if credentials:
        return credentials.credentials
    return None


def verify_token(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security)
) -> str:
    # For demonstration purposes: 401 without token, 403 if token==invalid
    if not credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"}
        )
    
    token = credentials.credentials
    if token == "invalid":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid authentication token"
        )
    
    return token


class AssetService:
    # Thin packaging, CRUD/statistics/topology are all thrown to Neo4jClient
    
    def __init__(self, db_client: Neo4jClient = Depends(get_db_client)):
        self.db = db_client
    
    def get_asset(self, asset_id: str) -> Optional[Asset]:
        return self.db.get_asset_by_id(asset_id)
    
    def list_assets(
        self,
        skip: int = 0,
        limit: int = 100,
        **filters
    ) -> tuple[List[Asset], int]:
        from ..repository.models import AssetType
        
        # Build query parameters
        search_params = {"limit": limit + skip}
        
        # Type filtering
        if "asset_type" in filters and filters["asset_type"]:
            search_params["asset_type"] = AssetType(filters["asset_type"])
        
        # Status filtering
        if "status" in filters and filters["status"]:
            search_params["status"] = filters["status"]
        
        # IP prefix filtering
        if "ip_prefix" in filters and filters["ip_prefix"]:
            search_params["ip_prefix"] = filters["ip_prefix"]
        
        # Hostname fuzzy matching
        if "hostname_pattern" in filters and filters["hostname_pattern"]:
            search_params["hostname_pattern"] = filters["hostname_pattern"]
        
        # Execute query
        assets = self.db.search_assets(**search_params)
        
        total = len(assets)
        return assets[skip:skip + limit], total
    
    def create_asset(self, asset_data: dict) -> Asset:
        asset = Asset(**asset_data)
        if self.db.create_asset(asset):
            return asset
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create asset"
        )
    
    def update_asset(self, asset_id: str, asset_data: dict) -> Optional[Asset]:
        asset = self.db.get_asset_by_id(asset_id)
        if not asset:
            return None
        
        # Update field
        for key, value in asset_data.items():
            if value is not None and hasattr(asset, key):
                setattr(asset, key, value)
        
        asset.last_updated = __import__('datetime').datetime.utcnow()
        
        # Recreate (Neo4j MERGE will update)
        if self.db.create_asset(asset):
            return asset
        return None
    
    def delete_asset(self, asset_id: str) -> bool:
        return self.db.delete_asset(asset_id)
    
    def get_statistics(self) -> dict:
        return self.db.get_statistics()
    
    def get_topology(self, ip_prefix: Optional[str] = None) -> dict:
        return self.db.get_network_topology(ip_prefix)
    
    def get_discovery_trends(self, days: int = 30) -> List[Dict]:
        return self.db.get_discovery_trends(days)


def get_asset_service(
    db_client: Neo4jClient = Depends(get_db_client)
) -> AssetService:
    return AssetService(db_client)


# ============== Configuration dependencies ==============

@lru_cache()
def get_api_config() -> dict:
    # Read the api section in config.yaml. If not, use the default host/port.
    import os
    import yaml
    
    config_path = os.path.join(
        os.path.dirname(__file__), 
        "..", "..", "config", "config.yaml"
    )
    
    if os.path.exists(config_path):
        with open(config_path, "r") as f:
            config = yaml.safe_load(f)
            return config.get("api", {})
    
    return {
        "host": "0.0.0.0",
        "port": 8000,
        "cors_origins": ["http://localhost:3000", "http://localhost:8501"]
    }
