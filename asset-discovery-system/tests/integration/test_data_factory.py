# fake data factory

import uuid
import random
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional

from src.repository.models import (
    Asset, AssetType, AssetStatus, DiscoveryMethod,
    NetworkInterface, ServicePort, AssetRelationship
)


class AssetFactory:
    
    # Sample data pool
    HOSTNAMES = [
        "web-server-01", "web-server-02", "web-server-03",
        "db-server-01", "db-server-02",
        "app-server-01", "app-server-02",
        "cache-01", "cache-02",
        "esxi-01", "esxi-02",
        "switch-01", "switch-02",
        "firewall-01",
        "nas-01"
    ]
    
    OS_NAMES = [
        ("Ubuntu", "20.04"),
        ("Ubuntu", "22.04"),
        ("CentOS", "7.9"),
        ("CentOS", "8.5"),
        ("Windows", "Server 2019"),
        ("Windows", "Server 2022"),
        ("Debian", "11"),
        ("Red Hat", "8.6"),
    ]
    
    IP_RANGES = [
        "192.168.1",
        "192.168.2",
        "10.0.0",
        "10.0.1",
        "172.16.0"
    ]
    
    SERVICES = [
        (22, "tcp", "ssh"),
        (80, "tcp", "http"),
        (443, "tcp", "https"),
        (3306, "tcp", "mysql"),
        (5432, "tcp", "postgresql"),
        (6379, "tcp", "redis"),
        (8080, "tcp", "http-proxy"),
        (53, "udp", "dns"),
    ]
    
    @classmethod
    def create_asset(
        cls,
        asset_type: Optional[AssetType] = None,
        index: int = 0,
        **overrides
    ) -> Asset:
        
        # Random or specified type
        if asset_type is None:
            asset_type = random.choice([
                AssetType.SERVER, AssetType.SERVER,
                AssetType.DATABASE,
                AssetType.WEB_SERVICE,
                AssetType.NETWORK_DEVICE,
            ])
        
        # Basic attributes
        hostname = overrides.get("hostname", cls.HOSTNAMES[index % len(cls.HOSTNAMES)])
        ip_range = overrides.get("ip_range", random.choice(cls.IP_RANGES))
        ip = f"{ip_range}.{random.randint(10, 250)}"
        primary_ip = overrides.get("primary_ip", ip)
        
        # MAC address
        mac = f"00:11:22:{random.randint(10,99):02x}:{random.randint(10,99):02x}:{random.randint(10,99):02x}"
        
        # OS information
        os_name, os_version = random.choice(cls.OS_NAMES)
        
        # Bar-making assets
        asset = Asset(
            id=overrides.get("id", str(uuid.uuid4())),
            name=overrides.get("name", hostname),
            hostname=hostname,
            asset_type=asset_type,
            primary_ip=primary_ip,
            primary_mac=overrides.get("primary_mac", mac),
            operating_system=overrides.get("operating_system", os_name),
            os_version=overrides.get("os_version", os_version),
            discovery_method=overrides.get("discovery_method", DiscoveryMethod.PASSIVE_TRAFFIC),
            status=overrides.get("status", AssetStatus.ACTIVE),
            confidence_score=overrides.get("confidence_score", random.uniform(0.7, 1.0)),
            first_seen=overrides.get("first_seen", datetime.utcnow() - timedelta(days=random.randint(1, 30))),
            last_seen=overrides.get("last_seen", datetime.utcnow()),
            tags=overrides.get("tags", [])
        )
        
        # Add network interface
        if overrides.get("add_interface", True):
            asset.network_interfaces.append(NetworkInterface(
                mac_address=overrides.get("primary_mac", mac),
                ip_address=primary_ip,
                is_primary=True
            ))
        
        # Add service
        if overrides.get("add_services", True):
            num_services = random.randint(1, 4)
            selected_services = random.sample(cls.SERVICES, num_services)
            
            for port, proto, svc_name in selected_services:
                asset.services.append(ServicePort(
                    port=port,
                    protocol=proto,
                    service_name=svc_name,
                    state="open"
                ))
                asset.open_ports.append(port)
        
        # Add extended attributes
        asset.properties.update(overrides.get("properties", {}))
        
        return asset
    
    @classmethod
    def create_assets(
        cls,
        count: int = 10,
        duplicate_ratio: float = 0.2
    ) -> List[Asset]:
        assets = []
        
        # Create base assets
        for i in range(count):
            asset = cls.create_asset(index=i)
            assets.append(asset)
        
        # Create a pair of duplicate test merges
        duplicate_count = int(count * duplicate_ratio)
        for i in range(duplicate_count):
            if i < len(assets):
                # Copy an existing asset but modify it slightly
                original = assets[i]
                duplicate = cls.create_asset(
                    hostname=f"{original.hostname}-backup",
                    primary_ip=original.primary_ip,  # Same IP
                    primary_mac=original.primary_mac,  # Same MAC
                    asset_type=original.asset_type,
                    operating_system=original.operating_system
                )
                assets.append(duplicate)
        
        return assets
    
    @classmethod
    def create_vm_with_host(
        cls,
        host_index: int = 0
    ) -> tuple[Asset, Asset]:
        
        # Host
        host = cls.create_asset(
            asset_type=AssetType.SERVER,
            index=host_index,
            hostname=f"esxi-{host_index+1:02d}",
            operating_system="VMware ESXi",
            os_version="7.0",
            properties={"is_host": True}
        )
        
        # virtual machine
        vm = cls.create_asset(
            asset_type=AssetType.SERVER,
            index=host_index + 100,
            hostname=f"vm-{host_index+1:02d}",
            operating_system="Ubuntu",
            os_version="20.04",
            properties={
                "vm_id": f"vm-{uuid.uuid4().hex[:8]}",
                "esxi_host": host.hostname
            }
        )
        
        return host, vm
    
    @classmethod
    def create_network_segment(
        cls,
        subnet: str = "192.168.1",
        server_count: int = 5,
        network_device_count: int = 2
    ) -> List[Asset]:
        
        assets = []
        
        # Create server
        for i in range(server_count):
            asset = cls.create_asset(
                index=i,
                ip_range=subnet,
                tags=[f"subnet-{subnet.split('.')[-1]}"]
            )
            assets.append(asset)
        
        # Create network device
        for i in range(network_device_count):
            device = cls.create_asset(
                asset_type=AssetType.NETWORK_DEVICE,
                index=200 + i,
                hostname=f"switch-{i+1:02d}",
                ip_range=subnet,
                operating_system="Cisco IOS",
                tags=["network-device", f"subnet-{subnet.split('.')[-1]}"]
            )
            assets.append(device)
        
        return assets


class RelationshipFactory:
    
    @staticmethod
    def create_relationship(
        source_id: str,
        target_id: str,
        rel_type: str = "CONNECTS_TO",
        **properties
    ) -> AssetRelationship:
        return AssetRelationship(
            source_id=source_id,
            target_id=target_id,
            relationship_type=rel_type,
            properties=properties
        )
    
    @classmethod
    def create_host_vm_relationships(
        cls,
        hosts: List[Asset],
        vms: List[Asset]
    ) -> List[AssetRelationship]:
        relationships = []
        
        for vm in vms:
            esxi_host = vm.properties.get("esxi_host")
            if esxi_host:
                # Find a matching host
                host = next(
                    (h for h in hosts if h.hostname == esxi_host),
                    None
                )
                if host:
                    relationships.append(cls.create_relationship(
                        host.id,
                        vm.id,
                        "HOSTS",
                        vm_id=vm.properties.get("vm_id")
                    ))
        
        return relationships
    
    @classmethod
    def create_subnet_relationships(
        cls,
        assets: List[Asset]
    ) -> List[AssetRelationship]:
        relationships = []
        
        # Group by subnet
        from collections import defaultdict
        subnet_groups = defaultdict(list)
        
        for asset in assets:
            ip = asset.primary_ip
            if ip:
                subnet = ".".join(ip.split(".")[:3])
                subnet_groups[subnet].append(asset)
        
        # Create connection relationships for each subnet
        for subnet, group in subnet_groups.items():
            if len(group) >= 2:
                for i in range(len(group)):
                    for j in range(i + 1, min(i + 3, len(group))):
                        relationships.append(cls.create_relationship(
                            group[i].id,
                            group[j].id,
                            "CONNECTS_TO",
                            subnet=subnet
                        ))
        
        return relationships


# scene script
class TestScenarios:
    
    @staticmethod
    def small_network() -> Dict[str, Any]:
        factory = AssetFactory()
        
        # Bar-making assets
        assets = []
        
        # 2 subnets
        for subnet in ["192.168.1", "192.168.2"]:
            assets.extend(factory.create_network_segment(
                subnet=subnet,
                server_count=3,
                network_device_count=1
            ))
        
        # Add host and VM
        for i in range(2):
            host, vm = factory.create_vm_with_host(i)
            assets.extend([host, vm])
        
        return {"assets": assets, "name": "小型网络"}
    
    @staticmethod
    def duplicate_detection_scenario() -> Dict[str, Any]:
        factory = AssetFactory()
        
        # Create base assets
        assets = factory.create_assets(count=5, duplicate_ratio=0.4)
        
        return {
            "assets": assets,
            "expected_duplicates": 2,
            "name": "重复检测"
        }
    
    @staticmethod
    def multi_source_discovery() -> Dict[str, Any]:
        
        # Zeek style
        zeek_assets = [
            AssetFactory.create_asset(
                discovery_method=DiscoveryMethod.PASSIVE_TRAFFIC,
                hostname="web-zeek-01"
            )
            for _ in range(3)
        ]
        
        # SNMP model
        snmp_assets = [
            AssetFactory.create_asset(
                asset_type=AssetType.NETWORK_DEVICE,
                discovery_method=DiscoveryMethod.ACTIVE_SCAN,
                hostname="switch-snmp-01"
            )
            for _ in range(2)
        ]
        
        # VMware model
        vmware_assets = []
        for i in range(2):
            _, vm = AssetFactory.create_vm_with_host(i)
            vm.discovery_method = DiscoveryMethod.API_ENRICHMENT
            vm.discovery_source = "vmware"
            vmware_assets.append(vm)
        
        assets = zeek_assets + snmp_assets + vmware_assets
        
        return {
            "assets": assets,
            "sources": ["zeek", "snmp", "vmware"],
            "name": "多数据源"
        }
