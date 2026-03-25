# Asset Extractor - Extract asset information from network traffic

import logging
from typing import Dict, List, Optional, Set, Any, Callable
from dataclasses import dataclass, field
from datetime import datetime
from collections import defaultdict

from ..repository.models import (
    Asset, AssetType, AssetStatus, DiscoveryMethod,
    NetworkInterface, ServicePort
)
from .zeek_collector import (
    ZeekCollector, ZeekConnRecord, ZeekDNSRecord,
    ZeekHTTPRecord, ZeekSSLRecord, ZeekKnownHostRecord,
    ZeekKnownServiceRecord
)
from .packet_parser import ParsedPacket, FlowRecord

logger = logging.getLogger(__name__)


@dataclass
class AssetFingerprint:
    # Store various characteristics to identify what assets are
    ip_addresses: Set[str] = field(default_factory=set)
    mac_addresses: Set[str] = field(default_factory=set)
    hostnames: Set[str] = field(default_factory=set)
    open_ports: Set[int] = field(default_factory=set)
    services: Set[str] = field(default_factory=set)
    os_hints: Set[str] = field(default_factory=set)
    
    # Application layer characteristics
    http_servers: Set[str] = field(default_factory=set)
    tls_snis: Set[str] = field(default_factory=set)
    software_banners: Set[str] = field(default_factory=set)


class AssetExtractor:
    
    # The asset type corresponding to the port is used to guess what kind of device this is.
    SERVICE_TYPE_MAP = {
        # Database port
        3306: AssetType.DATABASE,    # MySQL
        5432: AssetType.DATABASE,    # PostgreSQL
        1433: AssetType.DATABASE,    # MS SQL
        1521: AssetType.DATABASE,    # Oracle
        27017: AssetType.DATABASE,   # MongoDB
        6379: AssetType.DATABASE,    # Redis
        9200: AssetType.DATABASE,    # Elasticsearch
        
        # Web port
        80: AssetType.WEB_SERVICE,
        443: AssetType.WEB_SERVICE,
        8080: AssetType.WEB_SERVICE,
        8443: AssetType.WEB_SERVICE,
        8000: AssetType.WEB_SERVICE,
        3000: AssetType.WEB_SERVICE,  # Commonly used in development
        
        # API
        5000: AssetType.API_ENDPOINT,
        
        # Security related
        22: AssetType.SECURITY_DEVICE,   # SSH
    }
    
    # TTL determines the operating system, copied experience value
    TTL_OS_MAP = {
        (64, 64): "Linux/Unix",
        (128, 128): "Windows",
        (255, 255): "Cisco/Network Device",
    }
    
    def __init__(self, confidence_threshold: float = 0.5):
        self.confidence_threshold = confidence_threshold
        self.logger = logging.getLogger(__name__)
        
        # Temporarily store fingerprints, used when fusing multiple data sources
        self._fingerprints: Dict[str, AssetFingerprint] = defaultdict(AssetFingerprint)
        
        # Callback function list to notify others after discovering assets
        self._handlers: List[Callable[[Asset], None]] = []
    
    def register_handler(self, handler: Callable[[Asset], None]):
        # Register a callback to be called when an asset is found
        self._handlers.append(handler)
        self.logger.info(f"Asset handler registered: {handler.__name__}")
    
    def _dispatch_asset(self, asset: Asset):
        # Notify all registered handlers
        for handler in self._handlers:
            try:
                handler(asset)
            except Exception as e:
                self.logger.error(f"Asset handler error: {e}")
    
    def from_zeek_conn(self, record: ZeekConnRecord) -> Optional[Asset]:
        # Extract assets from Zeek conn.log, mainly looking at the responder (server)
        
        # Skip invalid IPs
        if not record.id_resp_h or record.id_resp_h in ("0.0.0.0", "255.255.255.255", "::"):
            return None
        
        # If the service is not recognized, only well-known ports will be retained.
        if not record.service and record.id_resp_p < 1024:
            pass  # Well-known ports remain
        elif not record.service:
            return None  # No need for anything else
        
        asset = Asset(
            primary_ip=record.id_resp_h,
            discovery_method=DiscoveryMethod.PASSIVE_TRAFFIC,
            discovery_source="zeek_conn",
            first_seen=record.ts,
            last_seen=record.ts,
            status=AssetStatus.DISCOVERED,
            confidence_score=0.6,
        )
        
        # If you have the MAC address, write it down.
        if record.resp_l2_addr:
            iface = NetworkInterface(
                mac_address=record.resp_l2_addr,
                ip_address=record.id_resp_h,
                is_primary=True
            )
            asset.network_interfaces.append(iface)
            asset.primary_mac = record.resp_l2_addr
        
        # Port information
        service_port = ServicePort(
            port=record.id_resp_p,
            protocol=record.proto.lower(),
            service_name=record.service,
            state="open"
        )
        asset.services.append(service_port)
        asset.open_ports.append(record.id_resp_p)
        
        # Guess the asset type
        asset.asset_type = self._infer_asset_type(
            record.id_resp_p,
            record.service,
            None
        )
        
        # Give intranet assets a default name
        if record.local_resp:
            asset.name = f"asset-{record.id_resp_h.replace('.', '-')}"
        
        # Add confidence when there is service
        if record.service:
            asset.confidence_score = min(0.8, asset.confidence_score + 0.1)
        # Confidence is also added when the connection is successful, SF = normal shutdown
        if record.conn_state in ("SF", "S1", "S2", "S3"):
            asset.confidence_score = min(0.9, asset.confidence_score + 0.1)
        
        self._dispatch_asset(asset)
        return asset
    
    def from_zeek_dns(self, record: ZeekDNSRecord) -> Optional[Asset]:
        # DNS records are mainly used to enrich host name information and do not directly generate assets.
        if not record.query:
            return None
        
        # Save it to your fingerprint and use it later when you associate it
        fingerprint = self._fingerprints[record.id_orig_h]
        fingerprint.ip_addresses.add(record.id_orig_h)
        
        hostname = record.query.rstrip('.')
        fingerprint.hostnames.add(hostname)
        
        # The IP in the parsing results is also saved.
        for answer in record.answers:
            if self._is_ip_address(answer):
                fingerprint.ip_addresses.add(answer)
        
        return None
    
    def from_zeek_http(self, record: ZeekHTTPRecord) -> Optional[Asset]:
        # HTTP logs, where the web service was discovered
        if not record.id_resp_h:
            return None
        
        asset = Asset(
            primary_ip=record.id_resp_h,
            discovery_method=DiscoveryMethod.PASSIVE_TRAFFIC,
            discovery_source="zeek_http",
            first_seen=record.ts,
            last_seen=record.ts,
            status=AssetStatus.DISCOVERED,
            confidence_score=0.7,
            asset_type=AssetType.WEB_SERVICE,
        )
        
        # Use Host header as host name
        if record.host:
            asset.hostname = record.host
            asset.name = record.host
        
        # HTTP service port
        service = ServicePort(
            port=record.id_resp_p,
            protocol="tcp",
            service_name="http",
            state="open"
        )
        if record.server:
            service.banner = record.server
            service.version = self._extract_version(record.server)
        
        asset.services.append(service)
        asset.open_ports.append(record.id_resp_p)
        
        # Additional Information
        asset.properties["http_method"] = record.method
        asset.properties["http_status"] = record.status_code
        
        self._dispatch_asset(asset)
        return asset
    
    def from_zeek_ssl(self, record: ZeekSSLRecord) -> Optional[Asset]:
        # SSL/TLS logs, HTTPS service here
        if not record.id_resp_h:
            return None
        
        asset = Asset(
            primary_ip=record.id_resp_h,
            discovery_method=DiscoveryMethod.PASSIVE_TRAFFIC,
            discovery_source="zeek_ssl",
            first_seen=record.ts,
            last_seen=record.ts,
            status=AssetStatus.DISCOVERED,
            confidence_score=0.75,
            asset_type=AssetType.WEB_SERVICE,
        )
        
        # SNI as hostname
        if record.server_name:
            asset.hostname = record.server_name
            asset.name = record.server_name
        
        # HTTPS service
        service = ServicePort(
            port=record.id_resp_p,
            protocol="tcp",
            service_name="https",
            banner=f"TLS {record.version}, {record.cipher}" if record.version else "HTTPS",
            state="open"
        )
        asset.services.append(service)
        asset.open_ports.append(record.id_resp_p)
        
        # Save the certificate information
        if record.cert_subject:
            asset.properties["ssl_cert_subject"] = record.cert_subject
        if record.cert_issuer:
            asset.properties["ssl_cert_issuer"] = record.cert_issuer
        if record.version:
            asset.properties["tls_version"] = record.version
        
        self._dispatch_asset(asset)
        return asset
    
    def from_zeek_known_host(self, record: ZeekKnownHostRecord) -> Optional[Asset]:
        # Zeek's known_hosts.log records all hosts seen
        if not record.host:
            return None
        
        asset = Asset(
            primary_ip=record.host,
            discovery_method=DiscoveryMethod.PASSIVE_TRAFFIC,
            discovery_source="zeek_known_hosts",
            first_seen=record.ts,
            last_seen=record.ts,
            status=AssetStatus.DISCOVERED,
            confidence_score=0.8,  # The one confirmed by Zeek is more accurate.
            asset_type=AssetType.SERVER,
        )
        
        asset.name = f"host-{record.host.replace('.', '-')}"
        
        # MAC address
        if record.mac:
            iface = NetworkInterface(
                mac_address=record.mac,
                ip_address=record.host,
                is_primary=True
            )
            asset.network_interfaces.append(iface)
            asset.primary_mac = record.mac
        
        self._dispatch_asset(asset)
        return asset
    
    def from_zeek_known_service(self, record: ZeekKnownServiceRecord) -> Optional[Asset]:
        # Known services identified by Zeek
        if not record.host:
            return None
        
        asset = Asset(
            primary_ip=record.host,
            discovery_method=DiscoveryMethod.PASSIVE_TRAFFIC,
            discovery_source="zeek_known_services",
            first_seen=record.ts,
            last_seen=record.ts,
            status=AssetStatus.DISCOVERED,
            confidence_score=0.85,  # Service testing is pretty accurate
        )
        
        # Guess asset type
        asset.asset_type = self._infer_asset_type(
            record.port_num,
            record.service[0] if record.service else None,
            None
        )
        
        # Add all detected services
        for svc in record.service:
            service_port = ServicePort(
                port=record.port_num,
                protocol=record.port_proto,
                service_name=svc,
                state="open"
            )
            asset.services.append(service_port)
        
        if record.port_num not in asset.open_ports:
            asset.open_ports.append(record.port_num)
        
        self._dispatch_asset(asset)
        return asset
    
    def from_packet(self, packet: ParsedPacket) -> Optional[Asset]:
        # Extract assets from real-time packet capture, single packet information is relatively small
        if not packet.dst_ip:
            return None
        
        # Skip broadcast and multicast
        if packet.dst_ip.startswith("224.") or packet.dst_ip.startswith("239."):
            return None
        if packet.dst_ip == "255.255.255.255":
            return None
        
        asset = Asset(
            primary_ip=packet.dst_ip,
            discovery_method=DiscoveryMethod.PASSIVE_TRAFFIC,
            discovery_source="packet_capture",
            first_seen=packet.timestamp,
            last_seen=packet.timestamp,
            status=AssetStatus.DISCOVERED,
            confidence_score=0.5,  # Single package reliability is low
        )
        
        # MAC address
        if packet.dst_mac:
            iface = NetworkInterface(
                mac_address=packet.dst_mac,
                ip_address=packet.dst_ip,
                is_primary=True
            )
            asset.network_interfaces.append(iface)
            asset.primary_mac = packet.dst_mac
        
        # Port information
        if packet.dst_port:
            service = ServicePort(
                port=packet.dst_port,
                protocol=packet.protocol.value.lower(),
                state="open"
            )
            
            # Application layer information
            if packet.http_host:
                service.service_name = "http"
                asset.hostname = packet.http_host
                asset.properties["http_user_agent"] = packet.http_user_agent
                asset.properties["http_method"] = packet.http_method
            elif packet.tls_sni:
                service.service_name = "https"
                asset.hostname = packet.tls_sni
            
            asset.services.append(service)
            asset.open_ports.append(packet.dst_port)
        
        # TTL guess operating system
        if packet.ttl:
            os_hint = self._guess_os_from_ttl(packet.ttl)
            if os_hint:
                asset.operating_system = os_hint
                asset.properties["ttl"] = packet.ttl
        
        # Guess asset type
        asset.asset_type = self._infer_asset_type(
            packet.dst_port,
            None,
            packet
        )
        
        # If there is application layer data, add confidence
        if packet.has_application_data:
            asset.confidence_score = min(0.8, asset.confidence_score + 0.2)
        
        self._dispatch_asset(asset)
        return asset
    
    def from_flow(self, flow: FlowRecord) -> Optional[Asset]:
        # Extracted from flow records, flows are aggregated information. More
        if not flow.dst_ip:
            return None
        
        asset = Asset(
            primary_ip=flow.dst_ip,
            discovery_method=DiscoveryMethod.PASSIVE_TRAFFIC,
            discovery_source="flow_aggregation",
            first_seen=flow.start_time,
            last_seen=flow.end_time,
            status=AssetStatus.ACTIVE,  # Stream Completed Description Active
            confidence_score=0.75,
        )
        
        # identified services
        if flow.detected_service:
            service = ServicePort(
                port=flow.dst_port,
                protocol=flow.protocol.lower(),
                service_name=flow.detected_service,
                banner=flow.application_banner,
                state="open"
            )
            asset.services.append(service)
        
        asset.open_ports.append(flow.dst_port)
        
        # HTTP
        if flow.http_hosts:
            asset.hostname = list(flow.http_hosts)[0]
            asset.properties["http_hosts"] = list(flow.http_hosts)
        if flow.http_methods:
            asset.properties["http_methods"] = list(flow.http_methods)
        
        # TLS
        if flow.tls_versions:
            asset.properties["tls_versions"] = list(flow.tls_versions)
        if flow.tls_ciphers:
            asset.properties["tls_ciphers"] = list(flow.tls_ciphers)
        
        # Traffic statistics
        asset.properties["flow_packets"] = flow.packet_count
        asset.properties["flow_bytes"] = flow.byte_count
        asset.properties["flow_duration"] = (flow.end_time - flow.start_time).total_seconds()
        
        # Guess asset type
        asset.asset_type = self._infer_asset_type(
            flow.dst_port,
            flow.detected_service,
            None
        )
        
        self._dispatch_asset(asset)
        return asset
    
    def _infer_asset_type(
        self,
        port: Optional[int],
        service_name: Optional[str],
        packet: Optional[Any]
    ) -> AssetType:
        # Guess what device this is based on the port and service name
        
        # Look at the port first
        if port and port in self.SERVICE_TYPE_MAP:
            return self.SERVICE_TYPE_MAP[port]
        
        # Look at the service name again
        if service_name:
            service_lower = service_name.lower()
            if any(db in service_lower for db in ["mysql", "postgres", "mongo", "redis", "oracle", "mssql"]):
                return AssetType.DATABASE
            if any(web in service_lower for web in ["http", "nginx", "apache", "iis"]):
                return AssetType.WEB_SERVICE
            if "ssh" in service_lower or "ssl" in service_lower:
                return AssetType.SECURITY_DEVICE
            if "dns" in service_lower or "dhcp" in service_lower:
                return AssetType.NETWORK_DEVICE
        
        # The high port may be a custom application
        if port and port > 1024:
            return AssetType.APPLICATION
        
        return AssetType.SERVER  # Default server
    
    def _guess_os_from_ttl(self, ttl: int) -> Optional[str]:
        # Use TTL to guess the operating system, simple but useful
        for (min_ttl, max_ttl), os_name in self.TTL_OS_MAP.items():
            if min_ttl <= ttl <= max_ttl:
                return os_name
        
        # approximate match
        if ttl <= 64:
            return "Linux/Unix (approx)"
        elif ttl <= 128:
            return "Windows (approx)"
        elif ttl <= 255:
            return "Network Device (approx)"
        
        return None
    
    def _is_ip_address(self, s: str) -> bool:
        # Check if it is an IP address, simple regular rule
        import re
        ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
        return bool(re.match(ip_pattern, s))
    
    def _extract_version(self, banner: str) -> Optional[str]:
        # Extract version number from Banner
        import re
        version_patterns = [
            r'/(\d+\.\d+(?:\.\d+)?)',
            r'version (\d+\.\d+(?:\.\d+)?)',
            r'\(?(\d+\.\d+(?:\.\d+)?)\)?',
        ]
        
        for pattern in version_patterns:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                return match.group(1)
        
        return None
    
    def build_asset_from_fingerprint(self, ip: str) -> Optional[Asset]:
        # Build complete assets from aggregated fingerprint information
        fingerprint = self._fingerprints.get(ip)
        if not fingerprint:
            return None
        
        asset = Asset(
            primary_ip=ip,
            discovery_method=DiscoveryMethod.PASSIVE_TRAFFIC,
            discovery_source="fingerprint_aggregation",
            asset_type=AssetType.SERVER,
        )
        
        # Incorporate all known information
        if fingerprint.hostnames:
            asset.hostname = list(fingerprint.hostnames)[0]
            asset.name = asset.hostname
        
        if fingerprint.mac_addresses:
            asset.primary_mac = list(fingerprint.mac_addresses)[0]
            for mac in fingerprint.mac_addresses:
                iface = NetworkInterface(
                    mac_address=mac,
                    ip_address=ip,
                    is_primary=(mac == asset.primary_mac)
                )
                asset.network_interfaces.append(iface)
        
        for port in fingerprint.open_ports:
            if port not in asset.open_ports:
                asset.open_ports.append(port)
        
        # operating system
        if fingerprint.os_hints:
            asset.operating_system = list(fingerprint.os_hints)[0]
        
        asset.confidence_score = 0.7
        
        return asset
    
    def clear_fingerprints(self):
        # Clear temporary fingerprints
        self._fingerprints.clear()
    
    def get_statistics(self) -> Dict[str, Any]:
        # Return statistics
        return {
            "fingerprints_count": len(self._fingerprints),
            "handler_count": len(self._handlers),
            "confidence_threshold": self.confidence_threshold,
        }


class ZeekAssetAdapter:
    
    def __init__(self, extractor: AssetExtractor):
        self.extractor = extractor
        self.logger = logging.getLogger(__name__)
    
    def handle_zeek_record(self, log_type: str, record: Dict[str, Any]):
        # Process various Zeek logs and distribute them to corresponding processing methods
        try:
            if "conn.log" in log_type:
                conn_record = ZeekConnRecord.from_dict(record)
                self.extractor.from_zeek_conn(conn_record)
                
            elif "dns.log" in log_type:
                dns_record = ZeekDNSRecord.from_dict(record)
                self.extractor.from_zeek_dns(dns_record)
                
            elif "http.log" in log_type:
                http_record = ZeekHTTPRecord.from_dict(record)
                self.extractor.from_zeek_http(http_record)
                
            elif "ssl.log" in log_type:
                ssl_record = ZeekSSLRecord.from_dict(record)
                self.extractor.from_zeek_ssl(ssl_record)
                
            elif "known_hosts.log" in log_type:
                host_record = ZeekKnownHostRecord.from_dict(record)
                self.extractor.from_zeek_known_host(host_record)
                
            elif "known_services.log" in log_type:
                svc_record = ZeekKnownServiceRecord.from_dict(record)
                self.extractor.from_zeek_known_service(svc_record)
                
        except Exception as e:
            self.logger.error(f"Failed to process Zeek record: {e}")
