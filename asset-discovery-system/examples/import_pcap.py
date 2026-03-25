#!/usr/bin/env python3
# PCAP pours in

import sys
import json
import requests
from pathlib import Path
from datetime import datetime
from typing import Dict, Set, Tuple
from collections import defaultdict

# API base URL
API_URL = "http://localhost:8000"

# See if there is scapy
try:
    from scapy.all import rdpcap, IP, TCP, UDP, ARP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("[ERROR] 需要安装 scapy: pip install scapy")
    sys.exit(1)


def extract_assets_from_pcap(pcap_path: str) -> Dict[str, dict]:
    print(f"[INFO] 正在分析 PCAP 文件: {pcap_path}")
    
    packets = rdpcap(pcap_path)
    print(f"[INFO] 总共 {len(packets)} 个数据包")
    
    # Asset information collection
    assets = defaultdict(lambda: {
        "ports": set(),
        "services": set(),
        "mac": None,
        "first_seen": None,
        "last_seen": None,
        "packet_count": 0
    })
    
    for pkt in packets:
        timestamp = float(pkt.time)
        
        # Process ARP packets (get MAC address)
        if ARP in pkt:
            arp = pkt[ARP]
            if arp.psrc:
                ip = arp.psrc
                assets[ip]["mac"] = arp.hwsrc
                assets[ip]["packet_count"] += 1
                if not assets[ip]["first_seen"]:
                    assets[ip]["first_seen"] = timestamp
                assets[ip]["last_seen"] = timestamp
        
        # Process IP packets
        if IP in pkt:
            ip_layer = pkt[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            
            # Document source and purpose
            for ip in [src_ip, dst_ip]:
                assets[ip]["packet_count"] += 1
                if not assets[ip]["first_seen"]:
                    assets[ip]["first_seen"] = timestamp
                assets[ip]["last_seen"] = timestamp
            
            # TCP port
            if TCP in pkt:
                tcp = pkt[TCP]
                # Record the destination port (assuming it is a server)
                if tcp.dport < 49152:  # Exclude ephemeral ports
                    assets[dst_ip]["ports"].add(tcp.dport)
                    # inference service
                    service = infer_service(tcp.dport, "tcp")
                    if service:
                        assets[dst_ip]["services"].add((tcp.dport, "tcp", service))
                
                # Record the source port (if this IP is also a server)
                if tcp.sport < 49152:
                    assets[src_ip]["ports"].add(tcp.sport)
                    service = infer_service(tcp.sport, "tcp")
                    if service:
                        assets[src_ip]["services"].add((tcp.sport, "tcp", service))
            
            # UDP port
            if UDP in pkt:
                udp = pkt[UDP]
                if udp.dport < 49152:
                    assets[dst_ip]["ports"].add(udp.dport)
                    service = infer_service(udp.dport, "udp")
                    if service:
                        assets[dst_ip]["services"].add((udp.dport, "udp", service))
    
    return dict(assets)


def infer_service(port: int, proto: str) -> str:
    common_ports = {
        22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
        80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
        3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
        6379: "Redis", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
        9200: "Elasticsearch", 27017: "MongoDB"
    }
    return common_ports.get(port, "")


def determine_asset_type(ports: Set[int]) -> str:
    web_ports = {80, 443, 8080, 8443}
    db_ports = {3306, 5432, 6379, 27017, 1433, 1521}
    
    if ports & web_ports and ports & db_ports:
        return "server"  # Probably application server
    elif ports & web_ports:
        return "web_service"
    elif ports & db_ports:
        return "database"
    elif 22 in ports or 3389 in ports:
        return "server"
    else:
        return "endpoint"


def create_asset(ip: str, info: dict) -> bool:
    asset_type = determine_asset_type(info["ports"])
    
    # Build service list
    services = []
    for port, proto, service_name in info["services"]:
        services.append({
            "port": port,
            "protocol": proto,
            "service_name": service_name
        })
    
    # If the service is not recognized but has a port, add the unknown service
    for port in info["ports"]:
        if not any(s["port"] == port for s in services):
            services.append({
                "port": port,
                "protocol": "tcp",
                "service_name": "unknown"
            })
    
    asset_data = {
        "name": f"discovered-{ip.replace('.', '-')}",
        "hostname": f"host-{ip.replace('.', '-')}",
        "asset_type": asset_type,
        "status": "active",
        "primary_ip": ip,
        "primary_mac": info["mac"],
        "description": f"自动发现于 {datetime.fromtimestamp(info['first_seen']).strftime('%Y-%m-%d %H:%M:%S')}",
        "services": services,
        "tags": ["auto-discovered", "pcap"]
    }
    
    try:
        resp = requests.post(
            f"{API_URL}/api/v1/assets",
            json=asset_data,
            headers={"Content-Type": "application/json"},
            timeout=10
        )
        return resp.status_code in (200, 201)
    except Exception as e:
        print(f"[ERROR] Create asset失败 {ip}: {e}")
        return False


def main():
    if len(sys.argv) < 2:
        print("用法: python import_pcap.py <pcap文件路径>")
        print("示例: python import_pcap.py ./data/pcap/capture.pcap")
        sys.exit(1)
    
    pcap_path = sys.argv[1]
    
    if not Path(pcap_path).exists():
        print(f"[ERROR] 文件不存在: {pcap_path}")
        sys.exit(1)
    
    print("=" * 60)
    print("  PCAP 资产导入工具")
    print("=" * 60)
    
    # Check API
    try:
        resp = requests.get(f"{API_URL}/health", timeout=5)
        if resp.status_code != 200:
            raise Exception("API 未就绪")
    except Exception as e:
        print(f"[ERROR] 无法连接到 API: {e}")
        print("请确保服务已启动: docker-compose up -d")
        sys.exit(1)
    
    # Withdraw assets
    assets = extract_assets_from_pcap(pcap_path)
    print(f"[INFO] 发现 {len(assets)} 个潜在资产\n")
    
    # Bar-making assets
    success_count = 0
    skip_count = 0
    
    for ip, info in sorted(assets.items()):
        # Skip assets without open ports (probably clients)
        if not info["ports"]:
            skip_count += 1
            continue
        
        print(f"  IP: {ip}")
        print(f"    MAC: {info['mac'] or 'N/A'}")
        print(f"    端口: {sorted(info['ports'])}")
        print(f"    服务: {[s[2] for s in info['services']]}")
        print(f"    包数: {info['packet_count']}")
        
        if create_asset(ip, info):
            print(f"    [OK] 已导入")
            success_count += 1
        else:
            print(f"    [FAIL] 导入失败")
        print()
    
    print("=" * 60)
    print(f"  完成: 成功导入 {success_count} 个资产, 跳过 {skip_count} 个")
    print("=" * 60)
    print(f"\n请刷新 Web 界面查看: http://localhost:8501")


if __name__ == "__main__":
    main()
