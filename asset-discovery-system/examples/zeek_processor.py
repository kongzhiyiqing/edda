#!/usr/bin/env python3
# Zeek Log Processor

import os
import sys
import json
import time
import requests
from pathlib import Path
from datetime import datetime
from collections import defaultdict

# Configuration
ZEEK_LOG_DIR = Path("./data/logs/zeek")
API_URL = "http://localhost:8000"
PROCESS_INTERVAL = 10  # Processing interval (seconds)

# Processed file records
processed_files = set()


def parse_zeek_json_line(line: str) -> dict:
    try:
        return json.loads(line)
    except:
        return None


def extract_assets_from_connlog(log_path: Path) -> dict:
    assets = defaultdict(lambda: {
        "ports": set(),
        "services": set(),
        "mac": None,
        "first_seen": None,
        "last_seen": None,
        "conn_count": 0,
        "orig_bytes": 0,
        "resp_bytes": 0
    })
    
    with open(log_path, 'r') as f:
        for line in f:
            if line.startswith('#'):
                continue
            
            record = parse_zeek_json_line(line)
            if not record:
                continue
            
            # The id may be at the top level or wrapped in an id object, as is the case with Zeek JSON
            orig_h = record.get('id.orig_h') or record.get('id', {}).get('orig_h')
            resp_h = record.get('id.resp_h') or record.get('id', {}).get('resp_h')
            resp_p = record.get('id.resp_p') or record.get('id', {}).get('resp_p')
            
            proto = record.get('proto', 'tcp')
            service = record.get('service', '')
            ts = record.get('ts')
            conn_state = record.get('conn_state', '')
            
            if not resp_h or not resp_p:
                continue
            
            # Only record the server port (< 49152) and the connection is successful
            if isinstance(resp_p, int) and resp_p < 49152 and conn_state in ['SF', 'S1', 'S2', 'S3', 'RSTO', 'RSTR']:
                assets[resp_h]["ports"].add(resp_p)
                assets[resp_h]["conn_count"] += 1
                
                if service:
                    assets[resp_h]["services"].add((resp_p, proto, service))
                
                if ts:
                    if not assets[resp_h]["first_seen"] or ts < assets[resp_h]["first_seen"]:
                        assets[resp_h]["first_seen"] = ts
                    if not assets[resp_h]["last_seen"] or ts > assets[resp_h]["last_seen"]:
                        assets[resp_h]["last_seen"] = ts
    
    return dict(assets)


def extract_assets_from_known_hosts(log_path: Path) -> dict:
    assets = {}
    
    with open(log_path, 'r') as f:
        for line in f:
            if line.startswith('#'):
                continue
            
            record = parse_zeek_json_line(line)
            if not record:
                continue
            
            host = record.get('host')
            mac = record.get('mac')
            
            if host:
                assets[host] = {
                    "mac": mac,
                    "first_seen": record.get('ts'),
                    "last_seen": record.get('ts')
                }
    
    return assets


def determine_asset_type(ports: set) -> str:
    web_ports = {80, 443, 8080, 8443}
    db_ports = {3306, 5432, 6379, 27017, 1433, 1521, 3307}
    
    if ports & web_ports and ports & db_ports:
        return "server"
    elif ports & web_ports:
        return "web_service"
    elif ports & db_ports:
        return "database"
    elif 22 in ports or 3389 in ports:
        return "server"
    else:
        return "endpoint"


def create_or_update_asset(ip: str, info: dict) -> bool:
    # First check if the asset already exists
    try:
        resp = requests.get(f"{API_URL}/api/v1/assets?ip_prefix={ip}", timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            if data.get('items'):
                print(f"  [SKIP] 资产已存在: {ip}")
                return True
    except:
        pass
    
    # Create new assets
    asset_type = determine_asset_type(info.get("ports", set()))
    
    services = []
    for port, proto, service_name in info.get("services", []):
        services.append({
            "port": port,
            "protocol": proto,
            "service_name": service_name
        })
    
    for port in info.get("ports", set()):
        if not any(s["port"] == port for s in services):
            services.append({
                "port": port,
                "protocol": "tcp",
                "service_name": "unknown"
            })
    
    first_seen = info.get('first_seen')
    if first_seen:
        first_seen_str = datetime.fromtimestamp(first_seen).strftime('%Y-%m-%d %H:%M:%S')
    else:
        first_seen_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    
    asset_data = {
        "name": f"zeek-{ip.replace('.', '-')}",
        "asset_type": asset_type,
        "status": "active",
        "primary_ip": ip,
        "primary_mac": info.get("mac"),
        "description": f"Zeek 自动发现于 {first_seen_str}",
        "services": services,
        "tags": ["auto-discovered", "zeek", "network-traffic"]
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
        print(f"  [ERROR] Create asset失败 {ip}: {e}")
        return False


def process_zeek_logs():
    if not ZEEK_LOG_DIR.exists():
        print(f"[INFO] Zeek 日志目录不存在: {ZEEK_LOG_DIR}")
        return 0
    
    log_files = list(ZEEK_LOG_DIR.glob("*.log"))
    if not log_files:
        return 0
    
    new_assets = 0
    
    for log_file in log_files:
        if log_file.name in processed_files:
            continue
        
        print(f"[PROCESS] 处理日志: {log_file.name}")
        
        if log_file.name == "conn.log":
            assets = extract_assets_from_connlog(log_file)
        elif log_file.name == "known_hosts.log":
            assets = extract_assets_from_known_hosts(log_file)
        else:
            continue
        
        for ip, info in assets.items():
            if create_or_update_asset(ip, info):
                new_assets += 1
        
        processed_files.add(log_file.name)
    
    return new_assets


def main():
    print("=" * 60)
    print("  Zeek 日志处理器")
    print("=" * 60)
    print(f"[CONFIG] 日志目录: {ZEEK_LOG_DIR}")
    print(f"[CONFIG] API 地址: {API_URL}")
    print(f"[CONFIG] 处理间隔: {PROCESS_INTERVAL} 秒")
    print()
    
    # Check API
    try:
        resp = requests.get(f"{API_URL}/health", timeout=5)
        if resp.status_code != 200:
            raise Exception("API 未就绪")
        print("[OK] API 服务连接正常\n")
    except Exception as e:
        print(f"[ERROR] 无法连接到 API: {e}")
        print("请确保服务已启动: docker-compose up -d")
        sys.exit(1)
    
    print("[RUNNING] 开始监控 Zeek 日志...")
    print("提示: 在另一个终端启动 Zeek 容器生成流量日志")
    print("      docker-compose -f docker-compose.zeek.yml up -d zeek")
    print()
    
    try:
        while True:
            new_count = process_zeek_logs()
            if new_count > 0:
                print(f"[INFO] 本轮发现 {new_count} 个新资产")
            
            time.sleep(PROCESS_INTERVAL)
    
    except KeyboardInterrupt:
        print("\n[STOP] 已停止")


if __name__ == "__main__":
    main()
