# pydantic models for API, similar to repository.models but only for serialization

from datetime import datetime
from typing import Dict, List, Optional, Any, Set
from enum import Enum

from pydantic import BaseModel, Field, ConfigDict


# ============== Basic model ==============

class AssetType(str, Enum):
    SERVER = "server"
    CONTAINER = "container"
    DATABASE = "database"
    WEB_SERVICE = "web_service"
    API_ENDPOINT = "api_endpoint"
    NETWORK_DEVICE = "network_device"
    STORAGE = "storage"
    SECURITY_DEVICE = "security_device"
    APPLICATION = "application"
    ENDPOINT = "endpoint"
    UNKNOWN = "unknown"


class AssetStatus(str, Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    DEPRECATED = "deprecated"
    DISCOVERED = "discovered"
    VERIFYING = "verifying"


class DiscoveryMethod(str, Enum):
    PASSIVE_TRAFFIC = "passive_traffic"
    ACTIVE_SCAN = "active_scan"
    API_ENRICHMENT = "api_enrichment"
    AGENT_REPORT = "agent_report"
    MANUAL_ENTRY = "manual_entry"


# ============== Network related models ==============

class NetworkInterfaceSchema(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    mac_address: Optional[str] = None
    ip_address: Optional[str] = None
    ip_addresses: List[str] = Field(default_factory=list)
    netmask: Optional[str] = None
    gateway: Optional[str] = None
    interface_name: Optional[str] = None
    is_primary: bool = False


class ServicePortSchema(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    port: int
    protocol: str = "tcp"
    service_name: Optional[str] = None
    banner: Optional[str] = None
    version: Optional[str] = None
    state: str = "open"


# ============== Asset request/response model ==============

class AssetCreate(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    name: Optional[str] = None
    hostname: Optional[str] = None
    display_name: Optional[str] = None
    asset_type: AssetType = AssetType.UNKNOWN
    category: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    
    primary_ip: Optional[str] = None
    primary_mac: Optional[str] = None
    network_interfaces: List[NetworkInterfaceSchema] = Field(default_factory=list)
    
    services: List[ServicePortSchema] = Field(default_factory=list)
    open_ports: List[int] = Field(default_factory=list)
    
    operating_system: Optional[str] = None
    os_version: Optional[str] = None
    architecture: Optional[str] = None
    
    properties: Dict[str, Any] = Field(default_factory=dict)
    
    discovery_method: DiscoveryMethod = DiscoveryMethod.MANUAL_ENTRY
    discovery_source: Optional[str] = None
    status: AssetStatus = AssetStatus.DISCOVERED
    confidence_score: float = Field(default=1.0, ge=0.0, le=1.0)
    
    parent_id: Optional[str] = None
    related_assets: List[str] = Field(default_factory=list)


class AssetUpdate(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    name: Optional[str] = None
    hostname: Optional[str] = None
    display_name: Optional[str] = None
    asset_type: Optional[AssetType] = None
    category: Optional[str] = None
    tags: Optional[List[str]] = None
    
    primary_ip: Optional[str] = None
    primary_mac: Optional[str] = None
    
    operating_system: Optional[str] = None
    os_version: Optional[str] = None
    architecture: Optional[str] = None
    
    properties: Optional[Dict[str, Any]] = None
    status: Optional[AssetStatus] = None
    confidence_score: Optional[float] = None
    
    parent_id: Optional[str] = None


class AssetResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    id: str
    name: Optional[str] = None
    hostname: Optional[str] = None
    display_name: Optional[str] = None
    asset_type: AssetType
    category: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    
    primary_ip: Optional[str] = None
    primary_mac: Optional[str] = None
    network_interfaces: List[NetworkInterfaceSchema] = Field(default_factory=list)
    
    services: List[ServicePortSchema] = Field(default_factory=list)
    open_ports: List[int] = Field(default_factory=list)
    
    operating_system: Optional[str] = None
    os_version: Optional[str] = None
    architecture: Optional[str] = None
    
    properties: Dict[str, Any] = Field(default_factory=dict)
    
    discovery_method: DiscoveryMethod
    discovery_source: Optional[str] = None
    first_seen: datetime
    last_seen: datetime
    last_updated: datetime
    status: AssetStatus
    confidence_score: float
    
    parent_id: Optional[str] = None
    related_assets: List[str] = Field(default_factory=list)


# ============== Query model ==============

class AssetQuery(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    asset_type: Optional[AssetType] = None
    status: Optional[AssetStatus] = None
    ip_prefix: Optional[str] = None
    hostname_pattern: Optional[str] = None
    mac_address: Optional[str] = None
    port: Optional[int] = None
    service_name: Optional[str] = None
    os_name: Optional[str] = None
    tags: Optional[List[str]] = None
    
    # time range
    first_seen_after: Optional[datetime] = None
    first_seen_before: Optional[datetime] = None
    last_seen_after: Optional[datetime] = None
    
    # Pagination
    skip: int = Field(default=0, ge=0)
    limit: int = Field(default=100, ge=1, le=1000)
    
    # sort
    sort_by: str = "last_seen"
    sort_order: str = "desc"  # asc, desc


class AssetListResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    total: int
    skip: int
    limit: int
    assets: List[AssetResponse]


# ============== Statistical Model ==============

class TypeStatistics(BaseModel):
    asset_type: str
    count: int
    percentage: float


class TimelinePoint(BaseModel):
    timestamp: datetime
    count: int


class StatisticsResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    total_assets: int
    active_assets: int
    discovered_today: int
    discovered_this_week: int
    
    by_type: List[TypeStatistics]
    by_status: Dict[str, int]
    by_discovery_method: Dict[str, int]
    
    # timeline
    discovery_timeline: List[TimelinePoint]
    
    # Popular services
    top_services: List[Dict[str, Any]]
    
    # Operating system distribution
    os_distribution: List[Dict[str, Any]]
    
    # Update time
    generated_at: datetime


# ============== Topological model ==============

class TopologyNode(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    id: str
    label: str
    type: str
    ip: Optional[str] = None
    status: str
    properties: Dict[str, Any] = Field(default_factory=dict)


class TopologyEdge(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    source: str
    target: str
    type: str
    properties: Dict[str, Any] = Field(default_factory=dict)


class TopologyResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    nodes: List[TopologyNode]
    edges: List[TopologyEdge]
    stats: Dict[str, int]


# ============== Discovery Mission Model ==============

class DiscoveryTask(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    task_id: str
    task_type: str  # zeek, snmp, ssh, vmware, etc.
    status: str  # pending, running, completed, failed
    params: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    progress: float = Field(default=0.0, ge=0.0, le=1.0)
    message: Optional[str] = None


class DiscoveryResult(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    task_id: str
    status: str
    assets_discovered: int
    assets_updated: int
    relationships_discovered: int
    duration_seconds: float
    errors: List[str] = Field(default_factory=list)
    completed_at: datetime


# ============== Universal response model ==============

class APIResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    success: bool
    message: str
    data: Optional[Any] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class ErrorResponse(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    success: bool = False
    error_code: str
    message: str
    details: Optional[Any] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)


# ============== WebSocket Message Model ==============

class WebSocketMessage(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    
    message_type: str  # asset_discovered, asset_updated, task_progress, etc.
    payload: Dict[str, Any]
    timestamp: datetime = Field(default_factory=datetime.utcnow)
