# /assets below CRUD, search, neighbors, tags

import logging
from typing import List, Optional
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Path, status
from fastapi.responses import JSONResponse

from ..schemas import (
    AssetCreate, AssetUpdate, AssetResponse, AssetQuery, AssetListResponse,
    APIResponse, ErrorResponse
)
from ..dependencies import get_asset_service, verify_token
from ...repository.models import Asset, AssetType

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/assets", tags=["Assets"])


def asset_to_response(asset: Asset) -> AssetResponse:
    # Convert domain model to API parameters
    return AssetResponse(
        id=asset.id,
        name=asset.name,
        hostname=asset.hostname,
        display_name=asset.display_name,
        asset_type=AssetType(asset.asset_type.value),
        category=asset.category,
        tags=asset.tags,
        primary_ip=asset.primary_ip,
        primary_mac=asset.primary_mac,
        network_interfaces=[
            {
                "mac_address": iface.mac_address,
                "ip_address": iface.ip_address,
                "ip_addresses": iface.ip_addresses,
                "netmask": iface.netmask,
                "gateway": iface.gateway,
                "interface_name": iface.interface_name,
                "is_primary": iface.is_primary
            }
            for iface in asset.network_interfaces
        ],
        services=[
            {
                "port": svc.port,
                "protocol": svc.protocol,
                "service_name": svc.service_name,
                "banner": svc.banner,
                "version": svc.version,
                "state": svc.state
            }
            for svc in asset.services
        ],
        open_ports=asset.open_ports,
        operating_system=asset.operating_system,
        os_version=asset.os_version,
        architecture=asset.architecture,
        properties=asset.properties,
        discovery_method=asset.discovery_method,
        discovery_source=asset.discovery_source,
        first_seen=asset.first_seen,
        last_seen=asset.last_seen,
        last_updated=asset.last_updated,
        status=asset.status,
        confidence_score=asset.confidence_score,
        parent_id=asset.parent_id,
        related_assets=asset.related_assets
    )


@router.get(
    "",
    response_model=AssetListResponse,
    summary="资产列表（分页+过滤）",
)
async def list_assets(
    asset_type: Optional[str] = Query(None, description="按类型筛"),
    status: Optional[str] = Query(None, description="按状态筛"),
    ip_prefix: Optional[str] = Query(None, description="IP 前缀"),
    hostname_pattern: Optional[str] = Query(None, description="主机名模糊"),
    tag: Optional[str] = Query(None, description="标签"),
    skip: int = Query(0, ge=0, description="跳过几条"),
    limit: int = Query(100, ge=1, le=1000, description="最多返回几条"),
    sort_by: str = Query("last_seen", description="排序字段"),
    sort_order: str = Query("desc", description="asc 或 desc"),
    service = Depends(get_asset_service)
):
    try:
        # Build filter conditions
        filters = {}
        if asset_type:
            filters["asset_type"] = asset_type
        if status:
            filters["status"] = status
        if ip_prefix:
            filters["ip_prefix"] = ip_prefix
        if hostname_pattern:
            filters["hostname_pattern"] = hostname_pattern
        
        # pull list
        assets, total = service.list_assets(skip=skip, limit=limit, **filters)
        
        # Convert to reactive model
        asset_responses = [asset_to_response(asset) for asset in assets]
        
        return AssetListResponse(
            total=total,
            skip=skip,
            limit=limit,
            assets=asset_responses
        )
        
    except Exception as e:
        logger.error(f"Error listing assets: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to list assets: {str(e)}"
        )


@router.get(
    "/search",
    response_model=AssetListResponse,
    summary="关键词搜资产",
)
async def search_assets(
    q: str = Query(..., min_length=1, description="搜主机名/IP 之类"),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    service = Depends(get_asset_service)
):
    try:
        # Search in multiple fields
        assets = service.db.search_assets(
            hostname_pattern=q,
            limit=limit + skip
        )
        
        # If the host name search is not enough, search for the IP again.
        if len(assets) < limit:
            ip_assets = service.db.search_assets(
                ip_prefix=q,
                limit=limit + skip - len(assets)
            )
            # Merge and remove duplicates
            seen_ids = {a.id for a in assets}
            for asset in ip_assets:
                if asset.id not in seen_ids:
                    assets.append(asset)
        
        total = len(assets)
        return AssetListResponse(
            total=total,
            skip=skip,
            limit=limit,
            assets=[asset_to_response(a) for a in assets[skip:skip + limit]]
        )
        
    except Exception as e:
        logger.error(f"Error searching assets: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Search failed: {str(e)}"
        )


@router.get(
    "/{asset_id}",
    response_model=AssetResponse,
    summary="单个资产详情",
)
async def get_asset(
    asset_id: str = Path(..., description="资产 id"),
    service = Depends(get_asset_service)
):
    asset = service.get_asset(asset_id)
    
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Asset not found: {asset_id}"
        )
    
    return asset_to_response(asset)


@router.post(
    "",
    response_model=AssetResponse,
    status_code=status.HTTP_201_CREATED,
    summary="手动建一条资产",
)
async def create_asset(
    asset_data: AssetCreate,
    service = Depends(get_asset_service)
):
    try:
        asset_dict = asset_data.model_dump()
        asset = service.create_asset(asset_dict)
        
        logger.info(f"Asset created: {asset.id}")
        return asset_to_response(asset)
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error creating asset: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to create asset: {str(e)}"
        )


@router.put(
    "/{asset_id}",
    response_model=AssetResponse,
    summary="更新资产（有啥传啥）",
)
async def update_asset(
    asset_data: AssetUpdate,
    asset_id: str = Path(..., description="资产 id"),
    service = Depends(get_asset_service)
):
    try:
        # Remove None values
        update_dict = {
            k: v for k, v in asset_data.model_dump().items() 
            if v is not None
        }
        
        if not update_dict:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No fields to update"
            )
        
        asset = service.update_asset(asset_id, update_dict)
        
        if not asset:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Asset not found: {asset_id}"
            )
        
        logger.info(f"Asset updated: {asset_id}")
        return asset_to_response(asset)
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error updating asset: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to update asset: {str(e)}"
        )


@router.delete(
    "/{asset_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="删资产",
)
async def delete_asset(
    asset_id: str = Path(..., description="资产 id"),
    service = Depends(get_asset_service)
):
    success = service.delete_asset(asset_id)
    
    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Asset not found: {asset_id}"
        )
    
    logger.info(f"Asset deleted: {asset_id}")
    return None


@router.get(
    "/{asset_id}/neighbors",
    response_model=List[dict],
    summary="图上的邻居节点",
)
async def get_asset_neighbors(
    asset_id: str = Path(..., description="资产 id"),
    relationship_type: Optional[str] = Query(None, description="关系类型，可选"),
    depth: int = Query(1, ge=1, le=3, description="跳几层"),
    service = Depends(get_asset_service)
):
    try:
        neighbors = service.db.get_asset_neighbors(
            asset_id,
            relationship_type=relationship_type,
            depth=depth
        )
        
        result = []
        for source, rel_type, target in neighbors:
            result.append({
                "source": asset_to_response(source),
                "relationship": rel_type,
                "target": asset_to_response(target)
            })
        
        return result
        
    except Exception as e:
        logger.error(f"Error getting neighbors: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to get neighbors: {str(e)}"
        )


@router.post(
    "/{asset_id}/tags",
    response_model=AssetResponse,
    summary="加标签",
)
async def add_tags(
    tags: List[str],
    asset_id: str = Path(..., description="资产 id"),
    service = Depends(get_asset_service)
):
    asset = service.get_asset(asset_id)
    
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Asset not found: {asset_id}"
        )
    
    # add new label
    for tag in tags:
        if tag not in asset.tags:
            asset.tags.append(tag)
    
    asset.last_updated = datetime.utcnow()
    service.db.create_asset(asset)  # MERGE will be updated
    
    return asset_to_response(asset)


@router.delete(
    "/{asset_id}/tags/{tag}",
    response_model=AssetResponse,
    summary="删掉某个标签",
)
async def remove_tag(
    asset_id: str = Path(..., description="资产 id"),
    tag: str = Path(..., description="标签名"),
    service = Depends(get_asset_service)
):
    asset = service.get_asset(asset_id)
    
    if not asset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Asset not found: {asset_id}"
        )
    
    if tag in asset.tags:
        asset.tags.remove(tag)
        asset.last_updated = datetime.utcnow()
        service.db.create_asset(asset)
    
    return asset_to_response(asset)
