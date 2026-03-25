# Asset domain model, Pydantic, is passed back to the business layer

from datetime import datetime
from enum import Enum
from typing import List, Optional, Dict, Any, Set
from pydantic import BaseModel, Field
import uuid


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
    PASSIVE_TRAFFIC = "passive_traffic"      # Passive traffic recognition
    ACTIVE_SCAN = "active_scan"              # Actively scanned
    API_ENRICHMENT = "api_enrichment"        # Interface completion
    AGENT_REPORT = "agent_report"            # Reported by Agent
    MANUAL_ENTRY = "manual_entry"            # Filled in by hand


class NetworkInterface(BaseModel):
    mac_address: Optional[str] = None
    ip_address: Optional[str] = None
    ip_addresses: List[str] = Field(default_factory=list)
    netmask: Optional[str] = None
    gateway: Optional[str] = None
    interface_name: Optional[str] = None
    is_primary: bool = False


class ServicePort(BaseModel):
    port: int
    protocol: str = "tcp"  # tcp or udp
    service_name: Optional[str] = None
    banner: Optional[str] = None
    version: Optional[str] = None
    state: str = "open"  # port status


class Asset(BaseModel):
    # primary key
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    
    # Basic information
    name: Optional[str] = None
    hostname: Optional[str] = None
    display_name: Optional[str] = None
    
    # Classification
    asset_type: AssetType = AssetType.UNKNOWN
    category: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    
    # network
    network_interfaces: List[NetworkInterface] = Field(default_factory=list)
    primary_ip: Optional[str] = None
    primary_mac: Optional[str] = None
    
    # service/port
    services: List[ServicePort] = Field(default_factory=list)
    open_ports: List[int] = Field(default_factory=list)
    
    # system
    operating_system: Optional[str] = None
    os_version: Optional[str] = None
    architecture: Optional[str] = None
    
    # Extended fields throw properties
    properties: Dict[str, Any] = Field(default_factory=dict)
    
    # How and when did you discover it?
    discovery_method: DiscoveryMethod = DiscoveryMethod.PASSIVE_TRAFFIC
    discovery_source: Optional[str] = None
    first_seen: datetime = Field(default_factory=datetime.utcnow)
    last_seen: datetime = Field(default_factory=datetime.utcnow)
    last_updated: datetime = Field(default_factory=datetime.utcnow)
    
    # status, confidence
    status: AssetStatus = AssetStatus.DISCOVERED
    confidence_score: float = Field(default=0.5, ge=0.0, le=1.0)
    
    # Father and son, relationship
    parent_id: Optional[str] = None  # Parent asset, such as the host machine
    related_assets: List[str] = Field(default_factory=list)
    
    # Pydantic v2 对 `datetime` 字段默认采用 ISO 格式序列化，
    # 因此无需再使用 v1 风格的 `class Config` / `json_encoders`。
    
    def get_all_ips(self) -> Set[str]:
        ips = set()
        for iface in self.network_interfaces:
            if iface.ip_address:
                ips.add(iface.ip_address)
            ips.update(iface.ip_addresses)
        if self.primary_ip:
            ips.add(self.primary_ip)
        return ips
    
    def get_all_macs(self) -> Set[str]:
        macs = set()
        for iface in self.network_interfaces:
            if iface.mac_address:
                macs.add(iface.mac_address)
        if self.primary_mac:
            macs.add(self.primary_mac)
        return macs
    
    def update_last_seen(self):
        self.last_seen = datetime.utcnow()
        self.last_updated = datetime.utcnow()
    
    def merge_from(self, other: 'Asset') -> 'Asset':
        # Who is new to whom?
        if other.hostname and (not self.hostname or other.last_updated > self.last_updated):
            self.hostname = other.hostname
        
        if other.name and (not self.name or other.last_updated > self.last_updated):
            self.name = other.name
            
        # Network card merging and deduplication
        existing_macs = self.get_all_macs()
        for iface in other.network_interfaces:
            if iface.mac_address and iface.mac_address not in existing_macs:
                self.network_interfaces.append(iface)
        
        # Port merging and deduplication
        existing_ports = {(s.port, s.protocol) for s in self.services}
        for svc in other.services:
            if (svc.port, svc.protocol) not in existing_ports:
                self.services.append(svc)
        
        # label union
        self.tags = list(set(self.tags + other.tags))
        
        # properties shoot in
        self.properties.update(other.properties)
        
        # Raise your time and confidence
        self.last_seen = max(self.last_seen, other.last_seen)
        self.last_updated = datetime.utcnow()
        self.confidence_score = max(self.confidence_score, other.confidence_score)
        
        return self


class AssetRelationship(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source_id: str
    target_id: str
    relationship_type: str  # hosts/connects_to and the like
    properties: Dict[str, Any] = Field(default_factory=dict)
    discovered_at: datetime = Field(default_factory=datetime.utcnow)
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)
    
    # Pydantic v2 对 `datetime` 字段默认采用 ISO 格式序列化，
    # 因此无需再使用 v1 风格的 `class Config` / `json_encoders`。


class AssetEvent(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    asset_id: str
    event_type: str  # event type
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    source: str
    details: Dict[str, Any] = Field(default_factory=dict)
    previous_state: Optional[Dict[str, Any]] = None


# Relationship type constants
class RelationshipType:
    HOSTS = "HOSTS"                    # Host drag container/virtual machine
    CONNECTS_TO = "CONNECTS_TO"        # Internet connection
    DEPENDS_ON = "DEPENDS_ON"          # Service dependencies
    MANAGES = "MANAGES"                # manage relationships
    PART_OF = "PART_OF"                # subordinate to
    RUNS_ON = "RUNS_ON"                # Who are you running on?
    EXPOSES = "EXPOSES"                # External exposure services
