# small HTTP client for the FastAPI backend

import json
import logging
from typing import Dict, List, Optional, Any
from datetime import datetime

import requests

logger = logging.getLogger(__name__)


class APIClient:
    
    def __init__(self, base_url: str = "http://localhost:8000"):
        self.base_url = base_url.rstrip("/")
        self.session = requests.Session()
        self.timeout = 30
        
        # Set default request headers
        self.session.headers.update({
            "Accept": "application/json",
            "Content-Type": "application/json"
        })
    
    def _request(
        self,
        method: str,
        endpoint: str,
        **kwargs
    ) -> Optional[Dict]:
        url = f"{self.base_url}{endpoint}"
        
        try:
            response = self.session.request(
                method=method,
                url=url,
                timeout=self.timeout,
                **kwargs
            )
            
            # Check response status
            response.raise_for_status()
            
            # Parse JSON
            if response.content:
                return response.json()
            return {}
            
        except requests.exceptions.ConnectionError:
            logger.error(f"Connection error: {url}")
            raise APIError("Cannot connect to API server. Please check if the server is running.")
        except requests.exceptions.Timeout:
            logger.error(f"Timeout: {url}")
            raise APIError("Request timeout. Please try again later.")
        except requests.exceptions.HTTPError as e:
            logger.error(f"HTTP error: {e}")
            # Try to parse error response
            try:
                error_data = e.response.json()
                raise APIError(error_data.get("message", str(e)))
            except:
                raise APIError(str(e))
        except Exception as e:
            logger.error(f"Request error: {e}")
            raise APIError(f"Request failed: {str(e)}")
    
    # ============== Asset interface ==============
    
    def list_assets(
        self,
        skip: int = 0,
        limit: int = 100,
        asset_type: Optional[str] = None,
        status: Optional[str] = None,
        ip_prefix: Optional[str] = None,
        hostname_pattern: Optional[str] = None,
        tag: Optional[str] = None
    ) -> Dict[str, Any]:
        params = {"skip": skip, "limit": limit}
        
        if asset_type:
            params["asset_type"] = asset_type
        if status:
            params["status"] = status
        if ip_prefix:
            params["ip_prefix"] = ip_prefix
        if hostname_pattern:
            params["hostname_pattern"] = hostname_pattern
        if tag:
            params["tag"] = tag
        
        return self._request("GET", "/api/v1/assets", params=params)
    
    def search_assets(self, query: str, limit: int = 100) -> Dict[str, Any]:
        return self._request(
            "GET",
            "/api/v1/assets/search",
            params={"q": query, "limit": limit}
        )
    
    def get_asset(self, asset_id: str) -> Optional[Dict]:
        return self._request("GET", f"/api/v1/assets/{asset_id}")
    
    def create_asset(self, asset_data: Dict) -> Dict:
        return self._request("POST", "/api/v1/assets", json=asset_data)
    
    def update_asset(self, asset_id: str, asset_data: Dict) -> Dict:
        return self._request(
            "PUT",
            f"/api/v1/assets/{asset_id}",
            json=asset_data
        )
    
    def delete_asset(self, asset_id: str) -> bool:
        try:
            self._request("DELETE", f"/api/v1/assets/{asset_id}")
            return True
        except APIError:
            return False
    
    def get_asset_neighbors(self, asset_id: str) -> List[Dict]:
        return self._request("GET", f"/api/v1/assets/{asset_id}/neighbors") or []
    
    def add_asset_tags(self, asset_id: str, tags: List[str]) -> Dict:
        return self._request(
            "POST",
            f"/api/v1/assets/{asset_id}/tags",
            json=tags
        )
    
    def remove_asset_tag(self, asset_id: str, tag: str) -> Dict:
        return self._request(
            "DELETE",
            f"/api/v1/assets/{asset_id}/tags/{tag}"
        )
    
    # ============== Statistics interface ==============
    
    def get_statistics(self) -> Dict[str, Any]:
        return self._request("GET", "/api/v1/statistics")
    
    def get_statistics_by_type(self) -> List[Dict]:
        return self._request("GET", "/api/v1/statistics/by-type") or []
    
    def get_dashboard_data(self) -> Dict[str, Any]:
        return self._request("GET", "/api/v1/statistics/dashboard")
    
    def get_discovery_trends(self, days: int = 30) -> List[Dict]:
        return self._request(
            "GET",
            "/api/v1/statistics/trends",
            params={"days": days}
        ) or []
    
    # ============== Topology interface ==============
    
    def get_topology(
        self,
        ip_prefix: Optional[str] = None,
        max_nodes: int = 500
    ) -> Dict[str, Any]:
        params = {"max_nodes": max_nodes}
        if ip_prefix:
            params["ip_prefix"] = ip_prefix
        
        return self._request("GET", "/api/v1/topology", params=params)
    
    def get_asset_subgraph(self, asset_id: str, depth: int = 2) -> Dict[str, Any]:
        return self._request(
            "GET",
            f"/api/v1/topology/asset/{asset_id}/subgraph",
            params={"depth": depth}
        )
    
    def find_shortest_path(self, source_id: str, target_id: str) -> Dict:
        return self._request(
            "GET",
            "/api/v1/topology/shortest-path",
            params={"source_id": source_id, "target_id": target_id}
        )
    
    def get_isolated_assets(self) -> List[Dict]:
        return self._request("GET", "/api/v1/topology/isolated-assets") or []
    
    # ============== Discovery task interface ==============
    
    def list_discovery_tasks(
        self,
        status: Optional[str] = None,
        task_type: Optional[str] = None
    ) -> List[Dict]:
        params = {}
        if status:
            params["status"] = status
        if task_type:
            params["task_type"] = task_type
        
        return self._request("GET", "/api/v1/discovery/tasks", params=params) or []
    
    def create_discovery_task(
        self,
        task_type: str,
        params: Optional[Dict] = None
    ) -> Dict:
        return self._request(
            "POST",
            "/api/v1/discovery/tasks",
            params={"task_type": task_type},
            json=params or {}
        )
    
    def get_discovery_task(self, task_id: str) -> Dict:
        return self._request("GET", f"/api/v1/discovery/tasks/{task_id}")
    
    def get_discovery_result(self, task_id: str) -> Dict:
        return self._request("GET", f"/api/v1/discovery/tasks/{task_id}/result")
    
    def cancel_discovery_task(self, task_id: str) -> Dict:
        return self._request(
            "POST",
            f"/api/v1/discovery/tasks/{task_id}/cancel"
        )
    
    def delete_discovery_task(self, task_id: str) -> bool:
        try:
            self._request("DELETE", f"/api/v1/discovery/tasks/{task_id}")
            return True
        except APIError:
            return False
    
    # ============== System interface ==============
    
    def health_check(self) -> Dict[str, Any]:
        try:
            return self._request("GET", "/health")
        except:
            return {"status": "unhealthy"}
    
    def get_api_info(self) -> Dict[str, Any]:
        return self._request("GET", "/api/v1/info")


class APIError(Exception):
    pass
