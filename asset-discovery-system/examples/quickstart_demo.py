#!/usr/bin/env python3
# Quick Start Demo Script

import requests
import json
import sys
from datetime import datetime

# API base address, default native Docker
API_URL = "http://localhost:8000"


def check_api():
    try:
        resp = requests.get(f"{API_URL}/health", timeout=5)
        if resp.status_code == 200:
            print("[OK] API service is running")
            return True
    except Exception as e:
        print(f"[ERROR] Cannot connect to API: {e}")
        print(f"   Make sure service is running: docker-compose up -d")
        return False


def create_asset(asset_data):
    try:
        resp = requests.post(
            f"{API_URL}/api/v1/assets",
            json=asset_data,
            headers={"Content-Type": "application/json"}
        )
        if resp.status_code in (200, 201):
            return resp.json()
        else:
            print(f"   错误: {resp.status_code} - {resp.text}")
            return None
    except Exception as e:
        print(f"   错误: {e}")
        return None


def create_assets_batch():
    
    assets = [
        {
            "name": "web-server-01",
            "hostname": "web01.company.local",
            "asset_type": "server",
            "status": "active",
            "primary_ip": "192.168.1.10",
            "primary_mac": "00:11:22:33:44:55",
            "operating_system": "Ubuntu 20.04 LTS",
            "os_version": "20.04",
            "description": "公司主 Web 服务器",
            "services": [
                {"port": 80, "protocol": "tcp", "service_name": "HTTP", "banner": "nginx/1.18.0"},
                {"port": 443, "protocol": "tcp", "service_name": "HTTPS"},
                {"port": 22, "protocol": "tcp", "service_name": "SSH"}
            ],
            "tags": ["production", "web", "critical"]
        },
        {
            "name": "db-server-01",
            "hostname": "db01.company.local",
            "asset_type": "database",
            "status": "active",
            "primary_ip": "192.168.1.11",
            "primary_mac": "00:11:22:33:44:66",
            "operating_system": "CentOS 8",
            "os_version": "8.3",
            "description": "主数据库服务器",
            "services": [
                {"port": 3306, "protocol": "tcp", "service_name": "MySQL", "version": "8.0"},
                {"port": 22, "protocol": "tcp", "service_name": "SSH"}
            ],
            "tags": ["production", "database", "critical"]
        },
        {
            "name": "vm-dev-01",
            "hostname": "dev01.company.local",
            "asset_type": "server",
            "status": "active",
            "primary_ip": "192.168.1.20",
            "primary_mac": "00:11:22:33:44:77",
            "operating_system": "Windows Server 2019",
            "os_version": "2019",
            "description": "开发Test虚拟机",
            "services": [
                {"port": 3389, "protocol": "tcp", "service_name": "RDP"},
                {"port": 5985, "protocol": "tcp", "service_name": "WinRM"}
            ],
            "tags": ["development", "vm", "windows"]
        },
        {
            "name": "switch-core-01",
            "hostname": "core-sw01.company.local",
            "asset_type": "network_device",
            "status": "active",
            "primary_ip": "192.168.1.1",
            "primary_mac": "00:AA:BB:CC:DD:EE",
            "description": "核心交换机",
            "services": [
                {"port": 22, "protocol": "tcp", "service_name": "SSH"},
                {"port": 161, "protocol": "udp", "service_name": "SNMP"}
            ],
            "tags": ["network", "switch", "core"]
        },
        {
            "name": "container-app-01",
            "hostname": "docker-host-01",
            "asset_type": "container",
            "status": "active",
            "primary_ip": "192.168.1.30",
            "primary_mac": "02:42:AC:11:00:02",
            "operating_system": "Alpine Linux",
            "os_version": "3.14",
            "description": "Docker 应用容器",
            "services": [
                {"port": 8080, "protocol": "tcp", "service_name": "HTTP", "banner": "Spring Boot"}
            ],
            "tags": ["container", "docker", "microservice"]
        },
        {
            "name": "firewall-01",
            "hostname": "fw01.company.local",
            "asset_type": "security_device",
            "status": "active",
            "primary_ip": "192.168.0.1",
            "primary_mac": "00:FF:AA:BB:CC:DD",
            "description": "边界防火墙",
            "services": [
                {"port": 443, "protocol": "tcp", "service_name": "HTTPS"},
                {"port": 22, "protocol": "tcp", "service_name": "SSH"}
            ],
            "tags": ["security", "firewall", "perimeter"]
        }
    ]
    
    created = []
    print(f"\n[CREATE] Creating {len(assets)} demo assets...\n")
    
    for i, asset in enumerate(assets, 1):
        print(f"  {i}. {asset['name']} ({asset['asset_type']}) - {asset['primary_ip']}")
        result = create_asset(asset)
        if result:
            created.append(result)
            print(f"     [OK] Created (ID: {result.get('id', 'N/A')[:8]}...)")
        else:
            print(f"     [FAIL] Failed to create")
    
    return created


def get_statistics():
    try:
        resp = requests.get(f"{API_URL}/api/v1/statistics")
        if resp.status_code == 200:
            return resp.json()
    except:
        pass
    return None


def main():
    print("=" * 60)
    print("  Asset Discovery System - Quick Start Demo")
    print("=" * 60)
    
    # Check API
    print("\n[CHECK] Checking API service...")
    if not check_api():
        sys.exit(1)
    
    # Bar-making assets
    created = create_assets_batch()
    
    print(f"\n" + "=" * 60)
    print(f"  [DONE] Demo completed! Created {len(created)} assets")
    print("=" * 60)
    
    # show statistics
    stats = get_statistics()
    if stats:
        print(f"\n[STATISTICS] Current system stats:")
        print(f"   Total assets: {stats.get('total_assets', 'N/A')}")
        print(f"   Active assets: {stats.get('active_assets', 'N/A')}")
        by_type = stats.get('by_type', [])
        if by_type:
            print(f"   By type:")
            for item in by_type:
                if isinstance(item, dict):
                    print(f"      - {item.get('type', 'N/A')}: {item.get('count', 0)}")
    
    print(f"\n[WEB] Please refresh the web interface to view data:")
    print(f"   http://localhost:8501")
    print(f"\n   Pages:")
    print(f"   - Overview: View asset statistics")
    print(f"   - Assets: View all assets")
    print(f"   - Topology: View network topology")
    print(f"   - Statistics: View charts and analysis")
    print()


if __name__ == "__main__":
    main()
