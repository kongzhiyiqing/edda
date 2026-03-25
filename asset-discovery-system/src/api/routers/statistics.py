# Statistics, dashboards, trends, etc.

import logging
from datetime import datetime, timedelta
from typing import Dict, List, Any
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, Query

from ..schemas import StatisticsResponse, TypeStatistics, TimelinePoint
from ..dependencies import get_asset_service

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/statistics", tags=["Statistics"])


def serialize_datetime(obj):
    # The time type returned by neo4j must also be able to be converted to ISO string
    if isinstance(obj, datetime):
        return obj.isoformat()
    elif hasattr(obj, 'to_native'):  # neo4j.time.DateTime
        return obj.to_native().isoformat()
    elif isinstance(obj, dict):
        return {k: serialize_datetime(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [serialize_datetime(item) for item in obj]
    return obj


@router.get(
    "",
    response_model=StatisticsResponse,
    summary="统计总览",
)
async def get_statistics(
    service = Depends(get_asset_service)
):
    try:
        # Get basic statistics
        stats = service.get_statistics()
        
        # Build response
        total_assets = stats.get("total_assets", 0)
        
        # Statistics by type
        by_type_raw = stats.get("by_type", {})
        by_type = []
        for asset_type, count in sorted(by_type_raw.items(), key=lambda x: x[1], reverse=True):
            by_type.append(TypeStatistics(
                asset_type=asset_type,
                count=count,
                percentage=(count / total_assets * 100) if total_assets > 0 else 0
            ))
        
        # The number of discoveries today/this week has been obtained from the database query
        discovered_today = stats.get("discovered_today", 0)
        discovered_this_week = stats.get("discovered_this_week", 0)
        
        # Generate discovery timeline (last 30 days)
        today_start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
        timeline = []
        for i in range(30, -1, -1):
            date = today_start - timedelta(days=i)
            # The processing is simplified here. In fact, statistics should be calculated on a daily basis.
            timeline.append(TimelinePoint(
                timestamp=date,
                count=0  # The number of discoveries per day should actually be calculated
            ))
        
        return StatisticsResponse(
            total_assets=total_assets,
            active_assets=stats.get("active_assets", total_assets),  # simplify
            discovered_today=discovered_today,
            discovered_this_week=discovered_this_week,
            by_type=by_type,
            by_status=stats.get("by_status", {}),
            by_discovery_method=stats.get("by_discovery_method", {}),
            discovery_timeline=timeline,
            top_services=[],  # To be realized
            os_distribution=[],  # To be realized
            generated_at=datetime.utcnow()
        )
        
    except Exception as e:
        logger.error(f"Error getting statistics: {e}")
        raise HTTPException(
            status_code=500,
            detail=f"Failed to get statistics: {str(e)}"
        )


@router.get(
    "/by-type",
    response_model=List[TypeStatistics],
    summary="按类型拆开数",
)
async def get_statistics_by_type(
    service = Depends(get_asset_service)
):
    try:
        stats = service.get_statistics()
        total = stats.get("total_assets", 0)
        by_type = stats.get("by_type", {})
        
        result = []
        for asset_type, count in sorted(by_type.items(), key=lambda x: x[1], reverse=True):
            result.append(TypeStatistics(
                asset_type=asset_type,
                count=count,
                percentage=(count / total * 100) if total > 0 else 0
            ))
        
        return result
        
    except Exception as e:
        logger.error(f"Error getting type statistics: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get(
    "/dashboard",
    response_model=Dict[str, Any],
    summary="前端首页要的块数据",
)
async def get_dashboard_data(
    service = Depends(get_asset_service)
):
    try:
        stats = service.get_statistics()
        
        # Get recently discovered assets and serialize
        recent = stats.get("recent_discoveries", [])[:10]
        recent = serialize_datetime(recent)
        
        result = {
            "summary": {
                "total_assets": stats.get("total_assets", 0),
                "total_types": len(stats.get("by_type", {})),
            },
            "distribution": {
                "by_type": stats.get("by_type", {}),
                "by_status": stats.get("by_status", {}),
            },
            "recent_discoveries": recent,
            "generated_at": datetime.utcnow().isoformat()
        }
        
        return serialize_datetime(result)
        
    except Exception as e:
        logger.error(f"Error getting dashboard data: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get(
    "/trends",
    response_model=List[TimelinePoint],
    summary="发现量随时间变",
)
async def get_discovery_trends(
    days: int = Query(30, ge=1, le=365, description="看多少天"),
    service = Depends(get_asset_service)
):
    try:
        # Get trend data from database
        trends = service.get_discovery_trends(days)
        
        # Convert to reactive model
        timeline = []
        for item in trends:
            from datetime import datetime
            timestamp = item.get("timestamp")
            if isinstance(timestamp, str):
                timestamp = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
            
            timeline.append(TimelinePoint(
                timestamp=timestamp,
                count=item.get("count", 0)
            ))
        
        return timeline
        
    except Exception as e:
        logger.error(f"Error getting trends: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get(
    "/services",
    response_model=List[Dict[str, Any]],
    summary="开放服务排行（占位）",
)
async def get_service_statistics(
    top: int = Query(20, ge=1, le=100, description="前几条"),
    service = Depends(get_asset_service)
):
    try:
        # Get services for all assets
        # Simplified processing here
        return []
        
    except Exception as e:
        logger.error(f"Error getting service statistics: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get(
    "/operating-systems",
    response_model=List[Dict[str, Any]],
    summary="OS 分布（占位）",
)
async def get_os_distribution(
    service = Depends(get_asset_service)
):
    try:
        # The processing is simplified here. In fact, the database should be queried.
        return []
        
    except Exception as e:
        logger.error(f"Error getting OS distribution: {e}")
        raise HTTPException(status_code=500, detail=str(e))
