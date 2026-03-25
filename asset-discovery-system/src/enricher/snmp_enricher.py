# SNMP supplementary information

import logging
import socket
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass
from datetime import datetime, timedelta

from .base import (
    BaseEnricher, EnrichmentResult, EnrichmentContext,
    EnrichmentSource, EnrichmentField, EnrichmentPriority
)
from ..repository.models import Asset, AssetType

# Try import pysnmp
try:
    from pysnmp.hlapi import (
        getCmd, nextCmd, SnmpEngine, CommunityData, UsmUserData,
        UdpTransportTarget, ContextData, ObjectType, ObjectIdentity,
        AuthProtocol, PrivProtocol
    )
    from pysnmp.smi.rfc1902 import ObjectIdentity as ObjIdentity
    PYSNMP_AVAILABLE = True
except ImportError:
    PYSNMP_AVAILABLE = False


@dataclass
class SNMPConfig:
    version: str = "2c"  # 1, 2c, 3
    community: str = "public"  # v1/v2c
    
    # SNMPv3 parameters
    username: str = ""
    auth_protocol: Optional[str] = None  # MD5, SHA
    auth_password: str = ""
    priv_protocol: Optional[str] = None  # DES, AES
    priv_password: str = ""
    
    timeout: int = 5
    retries: int = 3
    port: int = 161


class SNMPEnricher(BaseEnricher):
    
    # Commonly used OIDs
    OIDS = {
        # System MIB
        "sysDescr": "1.3.6.1.2.1.1.1.0",
        "sysObjectID": "1.3.6.1.2.1.1.2.0",
        "sysUpTime": "1.3.6.1.2.1.1.3.0",
        "sysContact": "1.3.6.1.2.1.1.4.0",
        "sysName": "1.3.6.1.2.1.1.5.0",
        "sysLocation": "1.3.6.1.2.1.1.6.0",
        "sysServices": "1.3.6.1.2.1.1.7.0",
        
        # Interface MIB
        "ifNumber": "1.3.6.1.2.1.2.1.0",
        "ifTable": "1.3.6.1.2.1.2.2.1",
        "ifDescr": "1.3.6.1.2.1.2.2.1.2",
        "ifType": "1.3.6.1.2.1.2.2.1.3",
        "ifMtu": "1.3.6.1.2.1.2.2.1.4",
        "ifSpeed": "1.3.6.1.2.1.2.2.1.5",
        "ifPhysAddress": "1.3.6.1.2.1.2.2.1.6",
        "ifAdminStatus": "1.3.6.1.2.1.2.2.1.7",
        "ifOperStatus": "1.3.6.1.2.1.2.2.1.8",
        
        # IP table
        "ipAdEntAddr": "1.3.6.1.2.1.4.20.1.1",
        "ipAdEntIfIndex": "1.3.6.1.2.1.4.20.1.2",
        "ipAdEntNetMask": "1.3.6.1.2.1.4.20.1.3",
        
        # ARP
        "ipNetToMediaPhysAddress": "1.3.6.1.2.1.4.22.1.2",
        "ipNetToMediaNetAddress": "1.3.6.1.2.1.4.22.1.3",
        
        # Host resource MIB
        "hrSystemUptime": "1.3.6.1.2.1.25.1.1.0",
        "hrSystemProcesses": "1.3.6.1.2.1.25.1.6.0",
        "hrMemorySize": "1.3.6.1.2.1.25.2.2.0",
        "hrProcessorLoad": "1.3.6.1.2.1.25.3.3.1.2",
        
        # Vendor OID
        "entPhysicalDescr": "1.3.6.1.2.1.47.1.1.1.1.2",
        "entPhysicalName": "1.3.6.1.2.1.47.1.1.1.1.7",
        "entPhysicalModelName": "1.3.6.1.2.1.47.1.1.1.1.13",
        "entPhysicalSerialNum": "1.3.6.1.2.1.47.1.1.1.1.11",
    }
    
    # Interface type comparison
    IF_TYPE_MAP = {
        1: "other",
        6: "ethernetCsmacd",
        24: "softwareLoopback",
        71: "ieee80211",  # WiFi
        135: "l2vlan",
        136: "l3ipvlan",
        161: "ieee8023adLag",
        53: "propVirtual",  # VLAN
    }
    
    # Manufacturer prefix
    VENDOR_OIDS = {
        "1.3.6.1.4.1.9.": "Cisco",
        "1.3.6.1.4.1.11.": "HP",
        "1.3.6.1.4.1.43.": "3Com",
        "1.3.6.1.4.1.45.": "Nortel",
        "1.3.6.1.4.1.1991.": "Foundry",
        "1.3.6.1.4.1.2636.": "Juniper",
        "1.3.6.1.4.1.2011.": "Huawei",
        "1.3.6.1.4.1.25506.": "H3C",
        "1.3.6.1.4.1.674.": "Dell",
        "1.3.6.1.4.1.318.": "APC",
        "1.3.6.1.4.1.14823.": "Aruba",
        "1.3.6.1.4.1.890.": "ZyXEL",
        "1.3.6.1.4.1.14988.": "MikroTik",
        "1.3.6.1.4.1.8072.": "Net-SNMP",
    }
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        super().__init__(config)
        self.snmp_config = self._parse_config(config or {})
        self.logger = logging.getLogger(__name__)
        self._cache: Dict[str, Tuple[Any, datetime]] = {}
        self._cache_ttl = timedelta(seconds=300)  # 5-minute cache
        
        if not PYSNMP_AVAILABLE:
            self.logger.warning("pysnmp not installed. SNMP enrichment disabled.")
            self._enabled = False
    
    @property
    def source(self) -> EnrichmentSource:
        return EnrichmentSource.SNMP
    
    @property
    def name(self) -> str:
        return "SNMPEnricher"
    
    def _parse_config(self, config: Dict[str, Any]) -> SNMPConfig:
        return SNMPConfig(
            version=config.get("version", "2c"),
            community=config.get("community", "public"),
            username=config.get("username", ""),
            auth_protocol=config.get("auth_protocol"),
            auth_password=config.get("auth_password", ""),
            priv_protocol=config.get("priv_protocol"),
            priv_password=config.get("priv_password", ""),
            timeout=config.get("timeout", 5),
            retries=config.get("retries", 3),
            port=config.get("port", 161)
        )
    
    def validate_config(self) -> bool:
        if not PYSNMP_AVAILABLE:
            return False
        
        if self.snmp_config.version in ("1", "2c"):
            if not self.snmp_config.community:
                self.logger.error("SNMP community required for v1/v2c")
                return False
        elif self.snmp_config.version == "3":
            if not self.snmp_config.username:
                self.logger.error("SNMPv3 username required")
                return False
        
        return True
    
    def can_enrich(self, context: EnrichmentContext) -> bool:
        if not self.enabled or not PYSNMP_AVAILABLE:
            return False
        
        target_ip = (
            context.target_ip or 
            (context.target_asset and context.target_asset.primary_ip)
        )
        
        if not target_ip:
            return False
        
        # 161/UDP cannot pass
        return self._is_snmp_port_open(target_ip)
    
    def _is_snmp_port_open(self, ip: str) -> bool:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2)
            sock.sendto(b"", (ip, 161))
            sock.close()
            return True
        except:
            return False
    
    def enrich(self, context: EnrichmentContext) -> EnrichmentResult:
        if not self.can_enrich(context):
            return self._create_failure_result("SNMP not available or target not reachable")
        
        target_ip = (
            context.target_ip or 
            (context.target_asset and context.target_asset.primary_ip)
        )
        
        start_time = datetime.utcnow()
        
        try:
            # Pull system MIB
            sys_info = self._get_system_info(target_ip)
            
            if not sys_info:
                return self._create_failure_result("Failed to retrieve SNMP data")
            
            # pull interface
            interfaces = self._get_interfaces(target_ip)
            
            # Assembly result
            asset_id = context.target_asset.id if context.target_asset else target_ip
            result = self._build_result(asset_id, sys_info, interfaces)
            
            duration = (datetime.utcnow() - start_time).total_seconds() * 1000
            result.duration_ms = duration
            
            return result
            
        except Exception as e:
            self.logger.error(f"SNMP enrichment error: {e}")
            return self._create_failure_result(str(e))
    
    def _get_system_info(self, ip: str) -> Dict[str, Any]:
        oids_to_query = [
            "sysDescr",
            "sysObjectID",
            "sysUpTime",
            "sysContact",
            "sysName",
            "sysLocation",
            "sysServices",
        ]
        
        result = {}
        for oid_name in oids_to_query:
            oid = self.OIDS.get(oid_name)
            value = self._snmp_get(ip, oid)
            if value is not None:
                result[oid_name] = value
        
        return result
    
    def _get_interfaces(self, ip: str) -> List[Dict[str, Any]]:
        interfaces = []
        
        # Number of interfaces
        if_number = self._snmp_get(ip, self.OIDS["ifNumber"])
        if not if_number:
            return interfaces
        
        try:
            num_interfaces = int(if_number)
        except:
            return interfaces
        
        # Check each interface in detail
        for idx in range(1, num_interfaces + 1):
            interface = {
                "index": idx,
                "description": self._snmp_get(ip, f"{self.OIDS['ifDescr']}.{idx}"),
                "type": self._snmp_get(ip, f"{self.OIDS['ifType']}.{idx}"),
                "mtu": self._snmp_get(ip, f"{self.OIDS['ifMtu']}.{idx}"),
                "speed": self._snmp_get(ip, f"{self.OIDS['ifSpeed']}.{idx}"),
                "mac": self._snmp_get(ip, f"{self.OIDS['ifPhysAddress']}.{idx}"),
                "admin_status": self._snmp_get(ip, f"{self.OIDS['ifAdminStatus']}.{idx}"),
                "oper_status": self._snmp_get(ip, f"{self.OIDS['ifOperStatus']}.{idx}"),
            }
            
            # MAC format
            if interface["mac"] and isinstance(interface["mac"], bytes):
                interface["mac"] = ":".join(f"{b:02x}" for b in interface["mac"])
            
            # Interface type
            if interface["type"]:
                try:
                    type_num = int(interface["type"])
                    interface["type_name"] = self.IF_TYPE_MAP.get(type_num, f"type-{type_num}")
                except:
                    interface["type_name"] = str(interface["type"])
            
            # rate
            if interface["speed"]:
                try:
                    speed = int(interface["speed"])
                    if speed >= 1_000_000_000:
                        interface["speed_gbps"] = speed / 1_000_000_000
                    elif speed >= 1_000_000:
                        interface["speed_mbps"] = speed / 1_000_000
                    elif speed >= 1_000:
                        interface["speed_kbps"] = speed / 1_000
                except:
                    pass
            
            # state
            status_map = {1: "up", 2: "down", 3: "testing"}
            if interface["admin_status"]:
                try:
                    interface["admin_status_str"] = status_map.get(
                        int(interface["admin_status"]), "unknown"
                    )
                except:
                    pass
            if interface["oper_status"]:
                try:
                    interface["oper_status_str"] = status_map.get(
                        int(interface["oper_status"]), "unknown"
                    )
                except:
                    pass
            
            interfaces.append(interface)
        
        return interfaces
    
    def _snmp_get(self, ip: str, oid: str) -> Optional[Any]:
        if not PYSNMP_AVAILABLE or not oid:
            return None
        
        # View cache
        cache_key = f"{ip}:{oid}"
        if cache_key in self._cache:
            value, timestamp = self._cache[cache_key]
            if datetime.utcnow() - timestamp < self._cache_ttl:
                return value
        
        try:
            # Build engine
            snmp_engine = SnmpEngine()
            
            # v2c or v3 credentials
            if self.snmp_config.version in ("1", "2c"):
                auth_data = CommunityData(
                    self.snmp_config.community,
                    mpModel=0 if self.snmp_config.version == "1" else 1
                )
            else:  # SNMPv3
                auth_data = UsmUserData(
                    self.snmp_config.username,
                    self.snmp_config.auth_password,
                    self.snmp_config.priv_password
                )
            
            # destination address
            transport = UdpTransportTarget(
                (ip, self.snmp_config.port),
                timeout=self.snmp_config.timeout,
                retries=self.snmp_config.retries
            )
            
            # Send GET
            errorIndication, errorStatus, errorIndex, varBinds = next(
                getCmd(
                    snmp_engine,
                    auth_data,
                    transport,
                    ContextData(),
                    ObjectType(ObjectIdentity(oid))
                )
            )
            
            if errorIndication:
                self.logger.debug(f"SNMP error for {ip}: {errorIndication}")
                return None
            elif errorStatus:
                self.logger.debug(f"SNMP error for {ip}: {errorStatus}")
                return None
            else:
                for varBind in varBinds:
                    value = varBind[1]
                    # Cache a bunch of
                    self._cache[cache_key] = (value, datetime.utcnow())
                    return value
            
            return None
            
        except Exception as e:
            self.logger.debug(f"SNMP get error for {ip}: {e}")
            return None
    
    def _build_result(
        self,
        asset_id: str,
        sys_info: Dict[str, Any],
        interfaces: List[Dict[str, Any]]
    ) -> EnrichmentResult:
        result = self._create_success_result("SNMP data retrieved successfully")
        fields = []
        
        # system
        if "sysName" in sys_info:
            fields.append(EnrichmentField(
                name="hostname",
                value=str(sys_info["sysName"]),
                source=self.source,
                confidence=0.9,
                priority=EnrichmentPriority.HIGH
            ))
        
        if "sysDescr" in sys_info:
            descr = str(sys_info["sysDescr"])
            fields.append(EnrichmentField(
                name="sys_descr",
                value=descr,
                source=self.source,
                confidence=1.0,
                priority=EnrichmentPriority.MEDIUM
            ))
            
            # Guess the system from sysDescr
            os_info = self._parse_os_from_description(descr)
            if os_info:
                fields.append(EnrichmentField(
                    name="operating_system",
                    value=os_info,
                    source=self.source,
                    confidence=0.7,
                    priority=EnrichmentPriority.MEDIUM
                ))
        
        if "sysObjectID" in sys_info:
            oid_str = str(sys_info["sysObjectID"])
            fields.append(EnrichmentField(
                name="sys_object_id",
                value=oid_str,
                source=self.source,
                confidence=1.0,
                priority=EnrichmentPriority.LOW
            ))
            
            # Recognize the manufacturer
            vendor = self._identify_vendor(oid_str)
            if vendor:
                fields.append(EnrichmentField(
                    name="vendor",
                    value=vendor,
                    source=self.source,
                    confidence=0.9,
                    priority=EnrichmentPriority.HIGH
                ))
        
        if "sysContact" in sys_info:
            fields.append(EnrichmentField(
                name="sys_contact",
                value=str(sys_info["sysContact"]),
                source=self.source,
                confidence=1.0,
                priority=EnrichmentPriority.LOW
            ))
        
        if "sysLocation" in sys_info:
            fields.append(EnrichmentField(
                name="sys_location",
                value=str(sys_info["sysLocation"]),
                source=self.source,
                confidence=1.0,
                priority=EnrichmentPriority.LOW
            ))
        
        if "sysUpTime" in sys_info:
            fields.append(EnrichmentField(
                name="sys_uptime",
                value=str(sys_info["sysUpTime"]),
                source=self.source,
                confidence=1.0,
                priority=EnrichmentPriority.LOW
            ))
        
        # Interface information is stuffed into fields
        if interfaces:
            fields.append(EnrichmentField(
                name="interface_count",
                value=len(interfaces),
                source=self.source,
                confidence=1.0,
                priority=EnrichmentPriority.MEDIUM
            ))
            
            # Up the mouth and MAC picked out
            active_interfaces = []
            mac_addresses = []
            
            for iface in interfaces:
                if iface.get("oper_status_str") == "up":
                    active_interfaces.append({
                        "index": iface["index"],
                        "description": iface.get("description"),
                        "speed_mbps": iface.get("speed_mbps"),
                        "speed_gbps": iface.get("speed_gbps"),
                    })
                
                if iface.get("mac"):
                    mac_addresses.append(iface["mac"])
            
            fields.append(EnrichmentField(
                name="active_interfaces",
                value=active_interfaces,
                source=self.source,
                confidence=0.9,
                priority=EnrichmentPriority.MEDIUM
            ))
            
            if mac_addresses:
                fields.append(EnrichmentField(
                    name="mac_addresses",
                    value=mac_addresses,
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.HIGH
                ))
        
        # Guess asset type
        asset_type = self._infer_asset_type(sys_info, interfaces)
        if asset_type:
            fields.append(EnrichmentField(
                name="asset_type",
                value=asset_type.value,
                source=self.source,
                confidence=0.7,
                priority=EnrichmentPriority.HIGH
            ))
        
        # All fields are inserted into the result
        for field in fields:
            result.add_field(asset_id, field)
        
        return result
    
    def _parse_os_from_description(self, descr: str) -> Optional[str]:
        descr_lower = descr.lower()
        
        os_patterns = {
            "cisco ios": "Cisco IOS",
            "cisco nx-os": "Cisco NX-OS",
            "junos": "Juniper JunOS",
            "linux": "Linux",
            "windows": "Windows",
            "freebsd": "FreeBSD",
            "netbsd": "NetBSD",
            "openbsd": "OpenBSD",
            "dell": "Dell Networking OS",
            "hp": "HP Networking OS",
            "aruba": "ArubaOS",
            "mikrotik": "RouterOS",
        }
        
        for pattern, os_name in os_patterns.items():
            if pattern in descr_lower:
                return os_name
        
        return None
    
    def _identify_vendor(self, oid: str) -> Optional[str]:
        for prefix, vendor in self.VENDOR_OIDS.items():
            if oid.startswith(prefix):
                return vendor
        return None
    
    def _infer_asset_type(
        self,
        sys_info: Dict[str, Any],
        interfaces: List[Dict[str, Any]]
    ) -> Optional[AssetType]:
        # Look at the sysServices bit
        services = sys_info.get("sysServices")
        if services:
            try:
                svc = int(services)
                # sysServices Guess what device it is based on the bits of RFC3418
                
                # More like a second floor
                if svc & 0x02 and not (svc & 0x04):
                    return AssetType.NETWORK_DEVICE
                # More like three layers
                if svc & 0x04:
                    return AssetType.NETWORK_DEVICE
                # More like a host
                if svc & 0x08 and not (svc & 0x02) and not (svc & 0x04):
                    return AssetType.SERVER
            except:
                pass
        
        # Interface multi-image switch
        if len(interfaces) > 4:
            # Most of them are on the second or third floor.
            return AssetType.NETWORK_DEVICE
        
        return AssetType.NETWORK_DEVICE  # Just use it as a network device if you don’t have any skills.
    
    def get_capabilities(self) -> List[str]:
        return [
            "hostname",
            "sys_descr",
            "operating_system",
            "sys_object_id",
            "vendor",
            "sys_contact",
            "sys_location",
            "sys_uptime",
            "interface_count",
            "active_interfaces",
            "mac_addresses",
            "asset_type",
        ]
