# VMware additional information

import logging
import ssl
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlparse

from .base import (
    BaseEnricher, EnrichmentResult, EnrichmentContext,
    EnrichmentSource, EnrichmentField, EnrichmentPriority
)
from ..repository.models import Asset, AssetType, NetworkInterface, DiscoveryMethod

# Try import pyvmomi
try:
    from pyVim.connect import SmartConnect, Disconnect
    from pyVmomi import vim, vmodl
    PYVMOMI_AVAILABLE = True
except ImportError:
    PYVMOMI_AVAILABLE = False
    vim = None
    vmodl = None


@dataclass
class VMwareConfig:
    host: str
    username: str
    password: str
    port: int = 443
    verify_ssl: bool = False
    timeout: int = 30


class VMwareEnricher(BaseEnricher):
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        super().__init__(config)
        self.vmware_config = self._parse_config(config or {})
        self._connection = None
        self._content = None
        self.logger = logging.getLogger(__name__)
        
        if not PYVMOMI_AVAILABLE:
            self.logger.warning("pyvmomi not installed. VMware enrichment disabled.")
            self._enabled = False
    
    @property
    def source(self) -> EnrichmentSource:
        return EnrichmentSource.VMWARE
    
    @property
    def name(self) -> str:
        return "VMwareEnricher"
    
    def _parse_config(self, config: Dict[str, Any]) -> VMwareConfig:
        return VMwareConfig(
            host=config.get("host", ""),
            username=config.get("username", ""),
            password=config.get("password", ""),
            port=config.get("port", 443),
            verify_ssl=config.get("verify_ssl", False),
            timeout=config.get("timeout", 30)
        )
    
    def validate_config(self) -> bool:
        if not PYVMOMI_AVAILABLE:
            return False
        
        if not all([
            self.vmware_config.host,
            self.vmware_config.username,
            self.vmware_config.password
        ]):
            self.logger.error("VMware config incomplete: host, username, password required")
            return False
        
        return True
    
    def can_enrich(self, context: EnrichmentContext) -> bool:
        if not self.enabled or not PYVMOMI_AVAILABLE:
            return False
        
        return bool(
            context.target_ip or 
            context.target_hostname or
            (context.target_asset and context.target_asset.primary_ip)
        )
    
    def _connect(self) -> bool:
        if not self.validate_config():
            return False
        
        try:
            # SSL context
            if self.vmware_config.verify_ssl:
                ssl_context = ssl.create_default_context()
            else:
                ssl_context = ssl.create_default_context()
                ssl_context.check_hostname = False
                ssl_context.verify_mode = ssl.CERT_NONE
            
            # connect
            self._connection = SmartConnect(
                host=self.vmware_config.host,
                user=self.vmware_config.username,
                pwd=self.vmware_config.password,
                port=self.vmware_config.port,
                sslContext=ssl_context,
                connectionPoolTimeout=self.vmware_config.timeout
            )
            
            self._content = self._connection.RetrieveContent()
            self.logger.info(f"Connected to vSphere: {self.vmware_config.host}")
            return True
            
        except Exception as e:
            self.logger.error(f"Failed to connect to vSphere: {e}")
            return False
    
    def _disconnect(self):
        if self._connection:
            try:
                Disconnect(self._connection)
                self.logger.debug("Disconnected from vSphere")
            except Exception as e:
                self.logger.warning(f"Error disconnecting: {e}")
            finally:
                self._connection = None
                self._content = None
    
    def enrich(self, context: EnrichmentContext) -> EnrichmentResult:
        if not self.can_enrich(context):
            return self._create_failure_result("Cannot enrich: enricher disabled or insufficient context")
        
        start_time = datetime.utcnow()
        
        try:
            # connect
            if not self._connect():
                return self._create_failure_result("Failed to connect to vSphere")
            
            # Identify search goals
            search_ip = context.target_ip
            search_hostname = context.target_hostname
            
            if context.target_asset:
                search_ip = search_ip or context.target_asset.primary_ip
                search_hostname = search_hostname or context.target_asset.hostname
            
            # Search for virtual machines
            vm_info = self._find_vm_by_ip_or_hostname(search_ip, search_hostname)
            
            if not vm_info:
                return self._create_failure_result(
                    f"No VM found with IP={search_ip}, hostname={search_hostname}"
                )
            
            # Extract details
            result = self._extract_vm_details(vm_info, context)
            
            # Calculation time
            duration = (datetime.utcnow() - start_time).total_seconds() * 1000
            result.duration_ms = duration
            
            return result
            
        except Exception as e:
            self.logger.error(f"VMware enrichment error: {e}")
            return self._create_failure_result(str(e))
        finally:
            self._disconnect()
    
    def _find_vm_by_ip_or_hostname(
        self,
        ip: Optional[str],
        hostname: Optional[str]
    ) -> Optional[Any]:
        if not self._content:
            return None
        
        # Get all virtual machines
        container = self._content.viewManager.CreateContainerView(
            self._content.rootFolder, [vim.VirtualMachine], True
        )
        
        try:
            for vm in container.view:
                # Templates and deleted VMs skipped
                if vm.config and vm.config.template:
                    continue
                
                # to IP
                if ip and vm.guest and vm.guest.ipAddress:
                    if vm.guest.ipAddress == ip:
                        return vm
                    # Scan all network card IPs
                    for nic in vm.guest.net:
                        if ip in nic.ipAddress:
                            return vm
                
                # Check hostname
                if hostname and vm.guest and vm.guest.hostName:
                    if vm.guest.hostName.lower() == hostname.lower():
                        return vm
                
                # to name
                if hostname and vm.name and vm.name.lower() == hostname.lower():
                    return vm
            
            return None
            
        finally:
            container.Destroy()
    
    def _extract_vm_details(
        self,
        vm: Any,
        context: EnrichmentContext
    ) -> EnrichmentResult:
        result = self._create_success_result(f"Found VM: {vm.name}")
        asset_id = context.target_asset.id if context.target_asset else vm._moId
        
        fields = []
        
        # Basic information
        fields.append(EnrichmentField(
            name="vm_name",
            value=vm.name,
            source=self.source,
            confidence=1.0,
            priority=EnrichmentPriority.HIGH
        ))
        
        fields.append(EnrichmentField(
            name="vm_id",
            value=vm._moId,
            source=self.source,
            confidence=1.0,
            priority=EnrichmentPriority.HIGH
        ))
        
        # Configuration information
        if vm.config:
            config = vm.config
            
            # CPU
            if config.hardware and config.hardware.numCPU:
                fields.append(EnrichmentField(
                    name="cpu_cores",
                    value=config.hardware.numCPU,
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.HIGH
                ))
            
            # Memory MB to GB
            if config.hardware and config.hardware.memoryMB:
                memory_gb = config.hardware.memoryMB / 1024
                fields.append(EnrichmentField(
                    name="memory_gb",
                    value=round(memory_gb, 2),
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.HIGH
                ))
            
            # operating system
            if config.guestId:
                guest_os = self._translate_guest_os(config.guestId)
                fields.append(EnrichmentField(
                    name="operating_system",
                    value=guest_os,
                    source=self.source,
                    confidence=0.9,
                    priority=EnrichmentPriority.HIGH
                ))
                
                fields.append(EnrichmentField(
                    name="os_guest_id",
                    value=config.guestId,
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.LOW
                ))
            
            # Annotations/Remarks
            if config.annotation:
                fields.append(EnrichmentField(
                    name="vm_notes",
                    value=config.annotation,
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.LOW
                ))
        
        # runtime information
        if vm.runtime:
            runtime = vm.runtime
            
            # power status
            if runtime.powerState:
                fields.append(EnrichmentField(
                    name="power_state",
                    value=str(runtime.powerState).replace("vim.VirtualMachine.PowerState.", ""),
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.MEDIUM
                ))
            
            # Host
            if runtime.host:
                host_name = runtime.host.name if hasattr(runtime.host, 'name') else str(runtime.host)
                fields.append(EnrichmentField(
                    name="esxi_host",
                    value=host_name,
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.MEDIUM
                ))
        
        # Client information requires Tools
        if vm.guest:
            guest = vm.guest
            
            # Hostname (more accurate)
            if guest.hostName:
                fields.append(EnrichmentField(
                    name="hostname",
                    value=guest.hostName,
                    source=self.source,
                    confidence=0.95,
                    priority=EnrichmentPriority.HIGH
                ))
            
            # IP
            if guest.ipAddress:
                fields.append(EnrichmentField(
                    name="guest_ip",
                    value=guest.ipAddress,
                    source=self.source,
                    confidence=0.95,
                    priority=EnrichmentPriority.HIGH
                ))
            
            # tool status
            if guest.toolsStatus:
                fields.append(EnrichmentField(
                    name="vmware_tools_status",
                    value=str(guest.toolsStatus).replace("vim.vm.GuestInfo.ToolsStatus.", ""),
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.LOW
                ))
            
            # Tool version
            if guest.toolsVersion:
                fields.append(EnrichmentField(
                    name="vmware_tools_version",
                    value=guest.toolsVersion,
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.LOW
                ))
            
            # Network card information
            for i, nic in enumerate(guest.net):
                if nic.ipAddress:
                    fields.append(EnrichmentField(
                        name=f"nic_{i}_ips",
                        value=list(nic.ipAddress),
                        source=self.source,
                        confidence=0.9,
                        priority=EnrichmentPriority.MEDIUM
                    ))
                
                if nic.macAddress:
                    fields.append(EnrichmentField(
                        name=f"nic_{i}_mac",
                        value=nic.macAddress,
                        source=self.source,
                        confidence=1.0,
                        priority=EnrichmentPriority.MEDIUM
                    ))
                
                if nic.network:
                    fields.append(EnrichmentField(
                        name=f"nic_{i}_network",
                        value=nic.network,
                        source=self.source,
                        confidence=1.0,
                        priority=EnrichmentPriority.LOW
                    ))
        
        # Store information
        if vm.storage:
            storage = vm.storage
            if storage.perDatastoreUsage:
                total_usage = sum(ds.committed for ds in storage.perDatastoreUsage)
                total_gb = total_usage / (1024**3)
                fields.append(EnrichmentField(
                    name="storage_used_gb",
                    value=round(total_gb, 2),
                    source=self.source,
                    confidence=0.9,
                    priority=EnrichmentPriority.MEDIUM
                ))
        
        # snapshot information
        if vm.snapshot:
            snapshot_count = self._count_snapshots(vm.snapshot.rootSnapshotList)
            fields.append(EnrichmentField(
                name="snapshot_count",
                value=snapshot_count,
                source=self.source,
                confidence=1.0,
                priority=EnrichmentPriority.LOW
            ))
        
        # tag (if available)
        try:
            if self._content.taggingManager:
                tags = self._get_vm_tags(vm)
                if tags:
                    fields.append(EnrichmentField(
                        name="tags",
                        value=tags,
                        source=self.source,
                        confidence=1.0,
                        priority=EnrichmentPriority.LOW
                    ))
        except:
            pass  # Tag functionality may not be available
        
        # Add all fields to results
        for field in fields:
            result.add_field(asset_id, field)
        
        return result
    
    def _translate_guest_os(self, guest_id: str) -> str:
        os_mapping = {
            "centos": "CentOS",
            "ubuntu": "Ubuntu",
            "debian": "Debian",
            "rhel": "Red Hat Enterprise Linux",
            "windows": "Windows",
            "win": "Windows",
            "sles": "SUSE Linux",
            "fedora": "Fedora",
            "coreos": "Container Linux",
            "vmware": "VMware Photon",
        }
        
        guest_lower = guest_id.lower()
        for key, value in os_mapping.items():
            if key in guest_lower:
                return value
        
        return guest_id.replace("other", "").replace("Guest", "").strip("-")
    
    def _count_snapshots(self, snapshots: List) -> int:
        count = 0
        for snap in snapshots:
            count += 1
            if snap.childSnapshotList:
                count += self._count_snapshots(snap.childSnapshotList)
        return count
    
    def _get_vm_tags(self, vm: Any) -> List[str]:
        tags = []
        try:
            tag_manager = self._content.taggingManager
            if tag_manager:
                attached_tags = tag_manager.ListAttachedTags(vm)
                for tag_id in attached_tags:
                    tag = tag_manager.GetTag(tag_id)
                    tags.append(tag.name)
        except:
            pass
        return tags
    
    def discover_all_vms(self) -> List[Asset]:
        assets = []
        
        try:
            if not self._connect():
                return assets
            
            container = self._content.viewManager.CreateContainerView(
                self._content.rootFolder, [vim.VirtualMachine], True
            )
            
            try:
                for vm in container.view:
                    # skip template
                    if vm.config and vm.config.template:
                        continue
                    
                    asset = self._vm_to_asset(vm)
                    if asset:
                        assets.append(asset)
                        
            finally:
                container.Destroy()
                
        except Exception as e:
            self.logger.error(f"VM discovery error: {e}")
        finally:
            self._disconnect()
        
        return assets
    
    def _vm_to_asset(self, vm: Any) -> Optional[Asset]:
        try:
            asset = Asset(
                name=vm.name,
                asset_type=AssetType.SERVER,
                discovery_method=DiscoveryMethod.API_ENRICHMENT,
                discovery_source="vmware",
            )
            
            # Pick IP
            if vm.guest and vm.guest.ipAddress:
                asset.primary_ip = vm.guest.ipAddress
            
            # Extract hostname
            if vm.guest and vm.guest.hostName:
                asset.hostname = vm.guest.hostName
            
            # Pick MAC
            if vm.guest and vm.guest.net:
                for nic in vm.guest.net:
                    if nic.macAddress:
                        iface = NetworkInterface(
                            mac_address=nic.macAddress,
                            ip_address=asset.primary_ip,
                            is_primary=True
                        )
                        asset.network_interfaces.append(iface)
                        asset.primary_mac = nic.macAddress
                        break
            
            # Extract operating system
            if vm.config and vm.config.guestId:
                asset.operating_system = self._translate_guest_os(vm.config.guestId)
            
            # Extract resource information
            if vm.config and vm.config.hardware:
                hw = vm.config.hardware
                if hw.numCPU:
                    asset.properties["cpu_cores"] = hw.numCPU
                if hw.memoryMB:
                    asset.properties["memory_gb"] = round(hw.memoryMB / 1024, 2)
            
            # Virtual machine specific fields
            asset.properties["vm_id"] = vm._moId
            asset.properties["vm_name"] = vm.name
            
            if vm.runtime and vm.runtime.host:
                asset.properties["esxi_host"] = vm.runtime.host.name if hasattr(vm.runtime.host, 'name') else str(vm.runtime.host)
            
            return asset
            
        except Exception as e:
            self.logger.warning(f"Failed to convert VM to asset: {e}")
            return None
    
    def get_capabilities(self) -> List[str]:
        return [
            "vm_name",
            "vm_id",
            "cpu_cores",
            "memory_gb",
            "operating_system",
            "os_guest_id",
            "vm_notes",
            "power_state",
            "esxi_host",
            "hostname",
            "guest_ip",
            "vmware_tools_status",
            "vmware_tools_version",
            "storage_used_gb",
            "snapshot_count",
            "tags",
        ]
