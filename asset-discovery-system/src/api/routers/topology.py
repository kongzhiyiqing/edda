# Topological graph, shortest path, subgraph, isolated point

import logging
from typing import Dict, List, Optional, Any

from fastapi import APIRouter, Depends, HTTPException, Query

from ..schemas import TopologyResponse, TopologyNode, TopologyEdge
from ..dependencies import get_asset_service
from ...repository.models import AssetRelationship

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/topology", tags=["Topology"])


@router.get(
    "",
    response_model=TopologyResponse,
    summary="整张拓扑（节点+边）",
)
async def get_topology(
    ip_prefix: Optional[str] = Query(None, description="IP 段过滤"),
    asset_type: Optional[str] = Query(None, description="类型过滤"),
    max_nodes: int = Query(500, ge=1, le=1000, description="节点上限"),
    service = Depends(get_asset_service)
):
    try:
        # Get topology data
        topology_data = service.get_topology(ip_prefix)
        
        # Convert to reactive model
        nodes = []
        edges = []
        
        for node_data in topology_data.get("nodes", []):
            nodes.append(TopologyNode(
                id=node_data["id"],
                label=node_data["label"],
                type=node_data["type"],
                ip=node_data.get("ip"),
                status=node_data.get("status", "unknown"),
                properties={k: v for k, v in node_data.items() 
                          if k not in ["id", "label", "type", "ip", "status"]}
            ))
        
        for edge_data in topology_data.get("edges", []):
            edges.append(TopologyEdge(
                source=edge_data["source"],
                target=edge_data["target"],
                type=edge_data.get("type", "CONNECTS_TO"),
                properties=edge_data.get("properties", {})
            ))
        
        return TopologyResponse(
            nodes=nodes,
            edges=edges,
            stats=topology_data.get("stats", {
                "node_count": len(nodes),
                "edge_count": len(edges)
            })
        )
        
    except Exception as e:
        logger.error(f"Error getting topology: {e}")
        raise HTTPException(
            status_code=500,
            detail=f"Failed to get topology: {str(e)}"
        )


@router.get(
    "/shortest-path",
    summary="Simplified shortest hop between two asset ids",
)
async def find_shortest_path(
    source_id: str = Query(..., description="起点资产 id"),
    target_id: str = Query(..., description="终点资产 id"),
    service = Depends(get_asset_service)
):
    try:
        # The shortest path algorithm should be implemented here
        # Simplified version: return neighbors directly
        neighbors = service.db.get_asset_neighbors(source_id)
        
        # Check if target is in neighbor
        for source, rel_type, target in neighbors:
            if target.id == target_id:
                return {
                    "path": [source_id, target_id],
                    "hops": 1,
                    "relationships": [rel_type]
                }
        
        return {
            "path": [],
            "hops": 0,
            "relationships": [],
            "message": "Path not found or too long"
        }
        
    except Exception as e:
        logger.error(f"Error finding path: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get(
    "/asset/{asset_id}/subgraph",
    response_model=TopologyResponse,
    summary="某个点周围挖一块子图",
)
async def get_asset_subgraph(
    asset_id: str,
    depth: int = Query(2, ge=1, le=5, description="BFS 几层"),
    service = Depends(get_asset_service)
):
    try:
        # Get central assets
        center_asset = service.get_asset(asset_id)
        if not center_asset:
            raise HTTPException(status_code=404, detail="Asset not found")
        
        # BFS traversal to obtain neighbors
        visited = {asset_id}
        current_level = {asset_id}
        all_edges = []
        
        for _ in range(depth):
            next_level = set()
            for current_id in current_level:
                neighbors = service.db.get_asset_neighbors(current_id, depth=1)
                for source, rel_type, target in neighbors:
                    edge = {
                        "source": source.id,
                        "target": target.id,
                        "type": rel_type
                    }
                    if edge not in all_edges:
                        all_edges.append(edge)
                    
                    if target.id not in visited:
                        visited.add(target.id)
                        next_level.add(target.id)
                    if source.id not in visited:
                        visited.add(source.id)
                        next_level.add(source.id)
            
            current_level = next_level
            if not current_level:
                break
        
        # Get all nodes
        nodes = []
        for node_id in visited:
            asset = service.get_asset(node_id)
            if asset:
                nodes.append({
                    "id": asset.id,
                    "label": asset.hostname or asset.primary_ip or asset.name or asset.id[:8],
                    "type": asset.asset_type.value if asset.asset_type else "unknown",
                    "ip": asset.primary_ip,
                    "status": asset.status.value
                })
        
        return TopologyResponse(
            nodes=[TopologyNode(**n) for n in nodes],
            edges=[TopologyEdge(**e) for e in all_edges],
            stats={
                "node_count": len(nodes),
                "edge_count": len(all_edges),
                "center_node": asset_id,
                "depth": depth
            }
        )
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting subgraph: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get(
    "/critical-assets",
    response_model=List[Dict[str, Any]],
    summary="hub 节点（占位）",
)
async def get_critical_assets(
    top: int = Query(10, ge=1, le=50, description="前几个"),
    service = Depends(get_asset_service)
):
    try:
        # The process is simplified here. In fact, the centrality index should be calculated.
        return []
        
    except Exception as e:
        logger.error(f"Error analyzing critical assets: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get(
    "/isolated-assets",
    response_model=List[Dict[str, Any]],
    summary="没连边的资产",
)
async def get_isolated_assets(
    service = Depends(get_asset_service)
):
    try:
        # Get all assets
        assets, _ = service.list_assets(limit=10000)
        
        isolated = []
        for asset in assets:
            neighbors = service.db.get_asset_neighbors(asset.id, depth=1)
            if not neighbors:
                isolated.append({
                    "id": asset.id,
                    "hostname": asset.hostname,
                    "ip": asset.primary_ip,
                    "type": asset.asset_type.value if asset.asset_type else "unknown"
                })
        
        return isolated
        
    except Exception as e:
        logger.error(f"Error finding isolated assets: {e}")
        raise HTTPException(status_code=500, detail=str(e))
