# relationship finder

import logging
import ipaddress
from typing import Dict, List, Optional, Set, Tuple, Any
from dataclasses import dataclass
from datetime import datetime
from collections import defaultdict

from ..repository.models import Asset, AssetRelationship, RelationshipType
from .base import CorrelationResult, CorrelationContext, CorrelationAction


@dataclass
class RelationshipRule:
    name: str
    description: str
    relationship_type: str
    enabled: bool = True


class RelationshipDetector:
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = logging.getLogger(__name__)
        
        # Enable/disable specific relationship types
        self._enable_hosts = self.config.get("enable_hosts", True)
        self._enable_connects = self.config.get("enable_connects", True)
        self._enable_depends = self.config.get("enable_depends", True)
        self._enable_manages = self.config.get("enable_manages", True)
        
        # IP subnet mask (used to determine network relationships)
        self._subnet_prefix = self.config.get("subnet_prefix", 24)
    
    def discover(self, context: CorrelationContext) -> CorrelationResult:
        start_time = datetime.utcnow()
        
        relationships = []
        all_assets = context.assets + context.candidate_pool
        asset_map = {a.id: a for a in all_assets}
        
        # Discover host-host relationships
        if self._enable_hosts:
            host_rels = self._discover_host_relationships(all_assets)
            relationships.extend(host_rels)
        
        # Discover network connections
        if self._enable_connects:
            connect_rels = self._discover_network_connections(all_assets)
            relationships.extend(connect_rels)
        
        # Discover service dependencies
        if self._enable_depends:
            depend_rels = self._discover_service_dependencies(all_assets)
            relationships.extend(depend_rels)
        
        # Discover management relationships
        if self._enable_manages:
            manage_rels = self._discover_management_relationships(all_assets)
            relationships.extend(manage_rels)
        
        # Remove duplicates
        unique_relationships = self._deduplicate_relationships(relationships)
        
        # Filter existing relationships
        existing_pairs = {
            (r.source_id, r.target_id, r.relationship_type)
            for r in context.existing_relationships
        }
        
        new_relationships = [
            r for r in unique_relationships
            if (r.source_id, r.target_id, r.relationship_type) not in existing_pairs
        ]
        
        duration = (datetime.utcnow() - start_time).total_seconds() * 1000
        
        return CorrelationResult(
            success=True,
            action=CorrelationAction.LINK,
            message=f"Discovered {len(new_relationships)} new relationships",
            new_relationships=new_relationships,
            duration_ms=duration
        )
    
    def _discover_host_relationships(
        self,
        assets: List[Asset]
    ) -> List[AssetRelationship]:
        relationships = []
        
        # Distinguish between host and virtual machine/container
        hosts = []
        guests = []
        
        for asset in assets:
            if asset.properties.get("vm_id") or asset.asset_type.value == "container":
                guests.append(asset)
            elif asset.properties.get("esxi_host") or asset.asset_type.value in ["server", "host"]:
                hosts.append(asset)
        
        # Method 1: Matching via VMware information
        for guest in guests:
            esxi_host = guest.properties.get("esxi_host")
            if esxi_host:
                # Find matching ESXi hosts
                for host in hosts:
                    if host.hostname == esxi_host or host.name == esxi_host:
                        rel = AssetRelationship(
                            source_id=host.id,
                            target_id=guest.id,
                            relationship_type=RelationshipType.HOSTS,
                            properties={
                                "discovery_method": "vmware_api",
                                "esxi_host": esxi_host
                            }
                        )
                        relationships.append(rel)
                        break
        
        # Method 2: Match by parent_id
        for guest in guests:
            parent_id = guest.parent_id
            if parent_id:
                for host in hosts:
                    if host.id == parent_id or host.properties.get("host_id") == parent_id:
                        rel = AssetRelationship(
                            source_id=host.id,
                            target_id=guest.id,
                            relationship_type=RelationshipType.HOSTS,
                            properties={
                                "discovery_method": "parent_id"
                            }
                        )
                        relationships.append(rel)
                        break
        
        return relationships
    
    def _discover_network_connections(
        self,
        assets: List[Asset]
    ) -> List[AssetRelationship]:
        relationships = []
        
        # Build IP -> Asset Mapping
        ip_to_assets = defaultdict(list)
        
        for asset in assets:
            for ip in asset.get_all_ips():
                try:
                    ip_obj = ipaddress.ip_address(ip)
                    if isinstance(ip_obj, ipaddress.IPv4Address) and not ip_obj.is_private:
                        continue  # Skip public IP
                    ip_to_assets[ip].append(asset)
                except:
                    continue
        
        # Group by subnet
        subnet_groups = defaultdict(list)
        
        for asset in assets:
            for ip in asset.get_all_ips():
                try:
                    network = ipaddress.ip_network(f"{ip}/{self._subnet_prefix}", strict=False)
                    subnet_key = str(network.network_address)
                    if asset not in subnet_groups[subnet_key]:
                        subnet_groups[subnet_key].append(asset)
                except:
                    continue
        
        # Assets in the same subnet establish a CONNECTS_TO relationship
        for subnet, subnet_assets in subnet_groups.items():
            if len(subnet_assets) < 2:
                continue
            
            # Establish a full connection (can be optimized to only connect specific ones, such as gateway to device)
            for i, asset1 in enumerate(subnet_assets):
                for asset2 in subnet_assets[i+1:]:
                    rel = AssetRelationship(
                        source_id=asset1.id,
                        target_id=asset2.id,
                        relationship_type=RelationshipType.CONNECTS_TO,
                        properties={
                            "discovery_method": "same_subnet",
                            "subnet": f"{subnet}/{self._subnet_prefix}",
                            "confidence": 0.6
                        },
                        confidence=0.6
                    )
                    relationships.append(rel)
        
        return relationships
    
    def _discover_service_dependencies(
        self,
        assets: List[Asset]
    ) -> List[AssetRelationship]:
        relationships = []
        
        # Identify specific services
        dbs = []  # database
        webs = []  # Web server
        apps = []  # application server
        
        db_ports = {3306, 5432, 1433, 1521, 27017, 6379, 9200}
        web_ports = {80, 443, 8080, 8443}
        
        for asset in assets:
            ports = {s.port for s in asset.services}
            
            if ports & db_ports:
                dbs.append(asset)
            if ports & web_ports:
                webs.append(asset)
            if ports - db_ports - web_ports:
                apps.append(asset)
        
        # Web server relies on database
        for web in webs:
            for db in dbs:
                # Check if they are on the same subnet
                if self._assets_in_same_subnet(web, db):
                    rel = AssetRelationship(
                        source_id=web.id,
                        target_id=db.id,
                        relationship_type=RelationshipType.DEPENDS_ON,
                        properties={
                            "discovery_method": "service_dependency",
                            "dependency_type": "web_to_database",
                            "confidence": 0.5
                        },
                        confidence=0.5
                    )
                    relationships.append(rel)
        
        # Application server depends on database
        for app in apps:
            for db in dbs:
                if self._assets_in_same_subnet(app, db):
                    rel = AssetRelationship(
                        source_id=app.id,
                        target_id=db.id,
                        relationship_type=RelationshipType.DEPENDS_ON,
                        properties={
                            "discovery_method": "service_dependency",
                            "dependency_type": "app_to_database",
                            "confidence": 0.5
                        },
                        confidence=0.5
                    )
                    relationships.append(rel)
        
        return relationships
    
    def _discover_management_relationships(
        self,
        assets: List[Asset]
    ) -> List[AssetRelationship]:
        relationships = []
        
        # Identity Management Tools
        managers = []
        managed = []
        
        for asset in assets:
            hostname = (asset.hostname or "").lower()
            name = (asset.name or "").lower()
            
            if any(x in hostname or x in name for x in ["vcenter", "vsphere", "manager", "controller"]):
                managers.append(asset)
            else:
                managed.append(asset)
        
        # Establish management relationships based on VMware information
        for manager in managers:
            for m in managed:
                if m.properties.get("vm_id"):
                    rel = AssetRelationship(
                        source_id=manager.id,
                        target_id=m.id,
                        relationship_type=RelationshipType.MANAGES,
                        properties={
                            "discovery_method": "vmware_infrastructure",
                            "confidence": 0.8
                        },
                        confidence=0.8
                    )
                    relationships.append(rel)
        
        return relationships
    
    def _assets_in_same_subnet(self, asset1: Asset, asset2: Asset) -> bool:
        ips1 = asset1.get_all_ips()
        ips2 = asset2.get_all_ips()
        
        for ip1 in ips1:
            try:
                network1 = ipaddress.ip_network(f"{ip1}/{self._subnet_prefix}", strict=False)
                for ip2 in ips2:
                    if ipaddress.ip_address(ip2) in network1:
                        return True
            except:
                continue
        
        return False
    
    def _deduplicate_relationships(
        self,
        relationships: List[AssetRelationship]
    ) -> List[AssetRelationship]:
        seen = set()
        unique = []
        
        for rel in relationships:
            key = (rel.source_id, rel.target_id, rel.relationship_type)
            reverse_key = (rel.target_id, rel.source_id, rel.relationship_type)
            
            if key not in seen and reverse_key not in seen:
                seen.add(key)
                unique.append(rel)
        
        return unique
    
    def build_network_topology(
        self,
        assets: List[Asset]
    ) -> Dict[str, Any]:
        context = CorrelationContext(assets=assets)
        result = self.discover(context)
        
        # Build nodes and edges
        nodes = []
        edges = []
        
        asset_ids = {a.id for a in assets}
        
        for asset in assets:
            nodes.append({
                "id": asset.id,
                "label": asset.hostname or asset.primary_ip or asset.name,
                "type": asset.asset_type.value if asset.asset_type else "unknown",
                "ip": asset.primary_ip
            })
        
        for rel in result.new_relationships:
            # Only include assets in the relationship that are in the list
            if rel.source_id in asset_ids and rel.target_id in asset_ids:
                edges.append({
                    "source": rel.source_id,
                    "target": rel.target_id,
                    "type": rel.relationship_type,
                    "confidence": rel.confidence
                })
        
        return {
            "nodes": nodes,
            "edges": edges,
            "stats": {
                "node_count": len(nodes),
                "edge_count": len(edges)
            }
        }
    
    def find_dependencies(
        self,
        asset: Asset,
        assets: List[Asset],
        depth: int = 1
    ) -> Dict[str, List[Asset]]:
        context = CorrelationContext(assets=assets)
        result = self.discover(context)
        
        depends_on = []
        depended_by = []
        
        for rel in result.new_relationships:
            if rel.source_id == asset.id and rel.relationship_type == RelationshipType.DEPENDS_ON:
                target = next((a for a in assets if a.id == rel.target_id), None)
                if target:
                    depends_on.append(target)
            
            if rel.target_id == asset.id and rel.relationship_type == RelationshipType.DEPENDS_ON:
                source = next((a for a in assets if a.id == rel.source_id), None)
                if source:
                    depended_by.append(source)
        
        return {
            "depends_on": depends_on,
            "depended_by": depended_by
        }
