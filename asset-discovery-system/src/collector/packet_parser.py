# Network packet parser

import logging
from pathlib import Path
from typing import Dict, List, Optional, Callable, Iterator, Any, Set, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from threading import Thread, Event
import queue

# Try import Scapy
try:
    from scapy.all import (
        sniff, rdpcap, Packet, IP, TCP, UDP, ICMP, ARP, DHCP,
        Ether, Raw, conf, get_if_list
    )
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    # Create placeholder
    Packet = object

logger = logging.getLogger(__name__)


class ProtocolType(str, Enum):
    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    ARP = "ARP"
    DHCP = "DHCP"
    OTHER = "OTHER"


@dataclass
class ParsedPacket:
    timestamp: datetime
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: ProtocolType = ProtocolType.OTHER
    payload_size: int = 0
    ttl: Optional[int] = None
    
    # Application layer information
    http_host: Optional[str] = None
    http_user_agent: Optional[str] = None
    http_method: Optional[str] = None
    tls_sni: Optional[str] = None
    dns_query: Optional[str] = None
    
    # Original quote (optional)
    raw_packet: Optional[Any] = field(default=None, repr=False)
    
    @property
    def is_tcp(self) -> bool:
        return self.protocol == ProtocolType.TCP
    
    @property
    def is_udp(self) -> bool:
        return self.protocol == ProtocolType.UDP
    
    @property
    def has_application_data(self) -> bool:
        return any([
            self.http_host,
            self.tls_sni,
            self.dns_query,
        ])


@dataclass
class FlowRecord:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    
    start_time: datetime
    end_time: datetime
    
    packet_count: int = 0
    byte_count: int = 0
    
    # Service detection
    detected_service: Optional[str] = None
    application_banner: Optional[str] = None
    
    # TLS
    tls_versions: Set[str] = field(default_factory=set)
    tls_ciphers: Set[str] = field(default_factory=set)
    
    # HTTP
    http_hosts: Set[str] = field(default_factory=set)
    http_methods: Set[str] = field(default_factory=set)
    
    def get_key(self) -> Tuple[str, str, int, int, str]:
        return (self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol)


class PacketParser:
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        
        if not SCAPY_AVAILABLE:
            self.logger.warning("Scapy not available. Packet capture features disabled.")
    
    def parse_pcap(self, file_path: str) -> Iterator[ParsedPacket]:
        if not SCAPY_AVAILABLE:
            self.logger.error("Scapy not available")
            return
        
        path = Path(file_path)
        if not path.exists():
            self.logger.error(f"PCAP file not found: {file_path}")
            return
        
        try:
            packets = rdpcap(str(file_path))
            self.logger.info(f"Loaded {len(packets)} packets from {file_path}")
            
            for pkt in packets:
                parsed = self._parse_packet(pkt)
                if parsed:
                    yield parsed
                    
        except Exception as e:
            self.logger.error(f"Failed to parse PCAP: {e}")
    
    def _parse_packet(self, pkt: Packet) -> Optional[ParsedPacket]:
        if not SCAPY_AVAILABLE:
            return None
        
        try:
            parsed = ParsedPacket(
                timestamp=datetime.now(),
                raw_packet=pkt
            )
            
            # Parsing the Ethernet layer
            if pkt.haslayer(Ether):
                eth = pkt[Ether]
                parsed.src_mac = eth.src
                parsed.dst_mac = eth.dst
            
            # ARP
            if pkt.haslayer(ARP):
                arp = pkt[ARP]
                parsed.protocol = ProtocolType.ARP
                parsed.src_ip = arp.psrc
                parsed.dst_ip = arp.pdst
                return parsed
            
            # IP
            if not pkt.haslayer(IP):
                return parsed  # Non-IP packets
            
            ip = pkt[IP]
            parsed.src_ip = ip.src
            parsed.dst_ip = ip.dst
            parsed.ttl = ip.ttl
            
            # Parsing the transport layer
            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                parsed.protocol = ProtocolType.TCP
                parsed.src_port = tcp.sport
                parsed.dst_port = tcp.dport
                
                # Parse application layer data
                self._parse_tcp_payload(pkt, parsed)
                
            elif pkt.haslayer(UDP):
                udp = pkt[UDP]
                parsed.protocol = ProtocolType.UDP
                parsed.src_port = udp.sport
                parsed.dst_port = udp.dport
                
                # DHCP
                if parsed.dst_port == 67 or parsed.dst_port == 68:
                    parsed.protocol = ProtocolType.DHCP
                
                # DNS
                self._parse_dns_payload(pkt, parsed)
            
            elif pkt.haslayer(ICMP):
                parsed.protocol = ProtocolType.ICMP
            
            # Calculate payload size
            if pkt.haslayer(Raw):
                parsed.payload_size = len(pkt[Raw].load)
            
            return parsed
            
        except Exception as e:
            self.logger.debug(f"Packet parse error: {e}")
            return None
    
    def _parse_tcp_payload(self, pkt: Packet, parsed: ParsedPacket):
        if not pkt.haslayer(Raw):
            return
        
        payload = bytes(pkt[Raw].load)
        if not payload:
            return
        
        try:
            # Try decoding to text
            text = payload.decode('utf-8', errors='ignore')
            
            # like request package
            if any(method in text[:20] for method in ['GET ', 'POST ', 'PUT ', 'DELETE ', 'HEAD ', 'OPTIONS ', 'PATCH ']):
                parsed.http_method = text.split(' ')[0] if ' ' in text else None
                
                # Host
                if 'Host: ' in text:
                    host_start = text.find('Host: ') + 6
                    host_end = text.find('\r\n', host_start)
                    if host_end > host_start:
                        parsed.http_host = text[host_start:host_end].strip()
                
                # UA
                if 'User-Agent: ' in text:
                    ua_start = text.find('User-Agent: ') + 12
                    ua_end = text.find('\r\n', ua_start)
                    if ua_end > ua_start:
                        parsed.http_user_agent = text[ua_start:ua_end].strip()
            
            # like response packet
            elif text.startswith('HTTP/'):
                # Extract Server header (processed in response)
                pass
            
            # Client Hello Let’s take a look (simplified)
            elif payload[0] == 0x16 and len(payload) > 5:  # handshake package
                self._parse_tls_client_hello(payload, parsed)
                
        except Exception as e:
            self.logger.debug(f"TCP payload parse error: {e}")
    
    def _parse_tls_client_hello(self, payload: bytes, parsed: ParsedPacket):
        try:
            # TLS record layer header 5 bytes: type, version, length
            if len(payload) < 5:
                return
            
            content_type = payload[0]
            if content_type != 0x16:  # Either shake hands or withdraw
                return
            
            # Find SNI and make do with fixed magic (complete analysis is too tiring)
            sni_marker = b'\x00\x00\x00\x13\x00\x11'  # server_name common magic number
            sni_pos = payload.find(sni_marker)
            if sni_pos > 0 and len(payload) > sni_pos + 7:
                name_len = payload[sni_pos + 7]
                if len(payload) > sni_pos + 8 + name_len:
                    sni = payload[sni_pos + 8:sni_pos + 8 + name_len]
                    parsed.tls_sni = sni.decode('utf-8', errors='ignore')
                    
        except Exception as e:
            self.logger.debug(f"TLS parse error: {e}")
    
    def _parse_dns_payload(self, pkt: Packet, parsed: ParsedPacket):
        # Simplified DNS resolution
        if not pkt.haslayer(Raw):
            return
        
        payload = bytes(pkt[Raw].load)
        if len(payload) < 12:
            return
        
        try:
            # DNS header parsing (simplified)
            # Actual implementation requires a complete DNS resolution library
            pass
        except Exception as e:
            self.logger.debug(f"DNS parse error: {e}")
    
    def get_available_interfaces(self) -> List[str]:
        if not SCAPY_AVAILABLE:
            return []
        
        try:
            return get_if_list()
        except Exception as e:
            self.logger.error(f"Failed to get interfaces: {e}")
            return []


class PacketCapture:
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self._stop_event = Event()
        self._capture_thread: Optional[Thread] = None
        self._packet_queue: queue.Queue = queue.Queue(maxsize=10000)
        self._callback: Optional[Callable[[ParsedPacket], None]] = None
        self._parser = PacketParser()
        
        if not SCAPY_AVAILABLE:
            self.logger.warning("Scapy not available. Live capture disabled.")
    
    def start(
        self,
        interface: Optional[str] = None,
        callback: Optional[Callable[[ParsedPacket], None]] = None,
        bpf_filter: Optional[str] = None,
        use_thread: bool = True
    ):
        if not SCAPY_AVAILABLE:
            self.logger.error("Scapy not available")
            return
        
        if self._capture_thread and self._capture_thread.is_alive():
            self.logger.warning("Capture already running")
            return
        
        self._callback = callback
        self._stop_event.clear()
        
        if use_thread:
            self._capture_thread = Thread(
                target=self._capture_loop,
                args=(interface, bpf_filter),
                daemon=True
            )
            self._capture_thread.start()
            self.logger.info(f"Packet capture started on interface: {interface or 'all'}")
        else:
            self._capture_loop(interface, bpf_filter)
    
    def stop(self):
        self._stop_event.set()
        if self._capture_thread:
            self._capture_thread.join(timeout=5)
        self.logger.info("Packet capture stopped")
    
    def _capture_loop(self, interface: Optional[str], bpf_filter: Optional[str]):
        def packet_handler(pkt):
            if self._stop_event.is_set():
                return
            
            try:
                parsed = self._parser._parse_packet(pkt)
                if parsed:
                    # Put into queue or call callback
                    if self._callback:
                        self._callback(parsed)
                    else:
                        try:
                            self._packet_queue.put_nowait(parsed)
                        except queue.Full:
                            pass
            except Exception as e:
                self.logger.debug(f"Packet handling error: {e}")
        
        try:
            sniff(
                iface=interface,
                filter=bpf_filter,
                prn=packet_handler,
                stop_filter=lambda x: self._stop_event.is_set(),
                store=False
            )
        except Exception as e:
            self.logger.error(f"Capture error: {e}")
    
    def get_packet(self, timeout: Optional[float] = None) -> Optional[ParsedPacket]:
        try:
            return self._packet_queue.get(timeout=timeout)
        except queue.Empty:
            return None
    
    def get_statistics(self) -> Dict[str, Any]:
        return {
            "is_running": self._capture_thread is not None and self._capture_thread.is_alive(),
            "queue_size": self._packet_queue.qsize(),
            "queue_maxsize": self._packet_queue.maxsize,
        }


class FlowAggregator:
    
    def __init__(self, timeout_seconds: int = 300):
        self.timeout_seconds = timeout_seconds
        self._flows: Dict[Tuple, FlowRecord] = {}
        self.logger = logging.getLogger(__name__)
    
    def add_packet(self, packet: ParsedPacket) -> Optional[FlowRecord]:
        if not packet.src_ip or not packet.dst_ip:
            return None
        
        # Generate stream keys (bidirectional)
        forward_key = (
            packet.src_ip, packet.dst_ip,
            packet.src_port or 0, packet.dst_port or 0,
            packet.protocol.value
        )
        reverse_key = (
            packet.dst_ip, packet.src_ip,
            packet.dst_port or 0, packet.src_port or 0,
            packet.protocol.value
        )
        
        # Find existing stream
        flow = self._flows.get(forward_key) or self._flows.get(reverse_key)
        
        if flow is None:
            # Create new stream
            flow = FlowRecord(
                src_ip=packet.src_ip,
                dst_ip=packet.dst_ip,
                src_port=packet.src_port or 0,
                dst_port=packet.dst_port or 0,
                protocol=packet.protocol.value,
                start_time=packet.timestamp,
                end_time=packet.timestamp,
            )
            self._flows[forward_key] = flow
        
        # update stream
        flow.packet_count += 1
        flow.byte_count += packet.payload_size
        flow.end_time = packet.timestamp
        
        # Collect application layer information
        if packet.http_host:
            flow.http_hosts.add(packet.http_host)
        if packet.http_method:
            flow.http_methods.add(packet.http_method)
        if packet.tls_sni:
            flow.tls_versions.add(packet.tls_sni)
        
        # Testing services
        if not flow.detected_service:
            flow.detected_service = self._detect_service(packet)
        
        # Check if timed out
        duration = (flow.end_time - flow.start_time).total_seconds()
        if duration > self.timeout_seconds:
            # Remove and return the completed stream
            if forward_key in self._flows:
                del self._flows[forward_key]
            if reverse_key in self._flows:
                del self._flows[reverse_key]
            return flow
        
        return None
    
    def _detect_service(self, packet: ParsedPacket) -> Optional[str]:
        port_service_map = {
            80: "HTTP",
            443: "HTTPS",
            22: "SSH",
            21: "FTP",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            123: "NTP",
            161: "SNMP",
            3389: "RDP",
            445: "SMB",
            139: "NetBIOS",
            3306: "MySQL",
            5432: "PostgreSQL",
            6379: "Redis",
            27017: "MongoDB",
            9200: "Elasticsearch",
            8080: "HTTP-Proxy",
            8443: "HTTPS-Alt",
        }
        
        # Check destination port
        if packet.dst_port in port_service_map:
            return port_service_map[packet.dst_port]
        
        # Check source port (probably response)
        if packet.src_port in port_service_map:
            return port_service_map[packet.src_port]
        
        # HTTP detection
        if packet.http_host or packet.http_method:
            return "HTTP"
        
        # HTTPS detection
        if packet.tls_sni:
            return "HTTPS"
        
        return None
    
    def get_expired_flows(self) -> List[FlowRecord]:
        now = datetime.now()
        expired = []
        keys_to_remove = []
        
        for key, flow in self._flows.items():
            idle_time = (now - flow.end_time).total_seconds()
            if idle_time > self.timeout_seconds:
                expired.append(flow)
                keys_to_remove.append(key)
        
        for key in keys_to_remove:
            del self._flows[key]
        
        return expired
    
    def get_all_flows(self) -> List[FlowRecord]:
        return list(self._flows.values())
    
    def clear(self):
        self._flows.clear()
