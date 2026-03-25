#!/usr/bin/env python3
# Import demo assets in batches

import requests
import random
from datetime import datetime, timedelta

API_URL = "http://localhost:8000/api/v1/assets"

# Demo asset data
DEMO_ASSETS = [
    # server
    {"name": "Web-Server-01", "asset_type": "server", "primary_ip": "192.168.1.10", 
     "operating_system": "Ubuntu 22.04", "services": [{"port": 80, "protocol": "tcp", "service_name": "http"},
                                                     {"port": 443, "protocol": "tcp", "service_name": "https"}]},
    {"name": "DB-Server-01", "asset_type": "database", "primary_ip": "192.168.1.11",
     "operating_system": "CentOS 8", "services": [{"port": 3306, "protocol": "tcp", "service_name": "mysql"}]},
    {"name": "App-Server-01", "asset_type": "server", "primary_ip": "192.168.1.12",
     "operating_system": "Windows Server 2019", "services": [{"port": 8080, "protocol": "tcp", "service_name": "tomcat"}]},
    
    # Network equipment
    {"name": "Core-Switch-01", "asset_type": "network_device", "primary_ip": "192.168.1.1",
     "services": [{"port": 22, "protocol": "tcp", "service_name": "ssh"}]},
    {"name": "Edge-Router-01", "asset_type": "network_device", "primary_ip": "192.168.1.254",
     "services": [{"port": 443, "protocol": "tcp", "service_name": "https"}]},
    
    # virtual machine
    {"name": "VM-Windows-01", "asset_type": "server", "primary_ip": "192.168.1.101",
     "operating_system": "Windows 10", "services": [{"port": 3389, "protocol": "tcp", "service_name": "rdp"}]},
    {"name": "VM-Linux-Dev", "asset_type": "server", "primary_ip": "192.168.1.102",
     "operating_system": "Ubuntu 20.04", "services": [{"port": 22, "protocol": "tcp", "service_name": "ssh"}]},
    
    # Web services
    {"name": "Nginx-Proxy", "asset_type": "web_service", "primary_ip": "192.168.1.20",
     "services": [{"port": 80, "protocol": "tcp", "service_name": "nginx"},
                  {"port": 443, "protocol": "tcp", "service_name": "nginx-ssl"}]},
    {"name": "API-Gateway", "asset_type": "api_endpoint", "primary_ip": "192.168.1.21",
     "services": [{"port": 8080, "protocol": "tcp", "service_name": "api"}]},
    
    # database
    {"name": "Redis-Cache", "asset_type": "database", "primary_ip": "192.168.1.30",
     "services": [{"port": 6379, "protocol": "tcp", "service_name": "redis"}]},
    {"name": "PostgreSQL-01", "asset_type": "database", "primary_ip": "192.168.1.31",
     "services": [{"port": 5432, "protocol": "tcp", "service_name": "postgresql"}]},
    
    # workstation/terminal
    {"name": "Dev-Workstation", "asset_type": "endpoint", "primary_ip": "192.168.1.150",
     "operating_system": "macOS 14", "services": []},
    {"name": "HR-PC-01", "asset_type": "endpoint", "primary_ip": "192.168.1.151",
     "operating_system": "Windows 11", "services": []},
    {"name": "Finance-PC-01", "asset_type": "endpoint", "primary_ip": "192.168.1.152",
     "operating_system": "Windows 10", "services": []},
    
    # safety equipment
    {"name": "Firewall-01", "asset_type": "security_device", "primary_ip": "192.168.1.2",
     "services": [{"port": 443, "protocol": "tcp", "service_name": "https"}]},
    {"name": "IDS-Sensor", "asset_type": "security_device", "primary_ip": "192.168.1.3",
     "services": [{"port": 22, "protocol": "tcp", "service_name": "ssh"}]},
    
    # storage
    {"name": "NAS-Storage", "asset_type": "storage", "primary_ip": "192.168.1.40",
     "services": [{"port": 445, "protocol": "tcp", "service_name": "smb"}]},
    
    # container
    {"name": "Docker-Host-01", "asset_type": "container", "primary_ip": "192.168.1.50",
     "operating_system": "Ubuntu 22.04", "services": [{"port": 2376, "protocol": "tcp", "service_name": "docker"}]},
]

def import_assets():
    print("=" * 60)
    print("  批量导入演示资产")
    print("=" * 60)
    print(f"API: {API_URL}")
    print(f"资产数量: {len(DEMO_ASSETS)}")
    print()
    
    success = 0
    failed = 0
    
    for i, asset in enumerate(DEMO_ASSETS, 1):
        # Add common fields
        asset_data = {
            **asset,
            "status": "active",
            "confidence_score": round(random.uniform(0.8, 1.0), 2),
            "tags": ["demo", "imported"],
            "description": f"演示资产 - 导入于 {datetime.now().strftime('%Y-%m-%d %H:%M')}"
        }
        
        try:
            resp = requests.post(
                API_URL,
                json=asset_data,
                headers={"Content-Type": "application/json"},
                timeout=5
            )
            
            if resp.status_code in (200, 201):
                print(f"[{i:2d}/{len(DEMO_ASSETS)}] ✅ {asset['name']:<20} ({asset['asset_type']})")
                success += 1
            else:
                print(f"[{i:2d}/{len(DEMO_ASSETS)}] ❌ {asset['name']:<20} - HTTP {resp.status_code}")
                failed += 1
                
        except Exception as e:
            print(f"[{i:2d}/{len(DEMO_ASSETS)}] ❌ {asset['name']:<20} - {e}")
            failed += 1
    
    print()
    print("=" * 60)
    print(f"导入完成: 成功 {success}, 失败 {failed}")
    print("=" * 60)
    print()
    print("访问 http://localhost:8501 查看结果")

if __name__ == "__main__":
    import_assets()
