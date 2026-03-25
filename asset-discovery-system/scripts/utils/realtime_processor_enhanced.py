#!/usr/bin/env python3
# Zeek log real-time extraction of assets (enhanced version)

import os
import sys
import json
import time
import argparse
import requests
import re
from pathlib import Path
from datetime import datetime
from collections import defaultdict
from typing import Dict, Set, Optional, List, Any


class ZeekLogParser:
    
    def __init__(self):
        self.field_names = []
        self.field_types = []
    
    @staticmethod
    def _flatten_zeek_json_conn_id(record: Dict[str, Any]) -> None:
        """
        Zeek LogAscii::use_json nests connection endpoints under 'id':
          {"id": {"orig_h": "...", "orig_p": 1, "resp_h": "...", "resp_p": 443}, ...}
        Extractors expect flat keys id.orig_h / id.resp_p (TSV-style).
        """
        if not isinstance(record, dict):
            return
        nid = record.get("id")
        if isinstance(nid, dict):
            for k, v in nid.items():
                record[f"id.{k}"] = v
    
    def parse_line(self, line: str) -> Optional[Dict]:
        line = line.strip()
        if not line:
            return None
        
        # # Begins with the Zeek metadata line
        if line.startswith('#'):
            self._parse_header(line)
            return None
        
        # One JSON per line
        if line.startswith('{'):
            try:
                rec = json.loads(line)
                if isinstance(rec, dict):
                    self._flatten_zeek_json_conn_id(rec)
                return rec
            except Exception:
                return None
        
        # press tab to cut
        if self.field_names:
            return self._parse_tsv_line(line)
        
        return None
    
    def _parse_header(self, line: str):
        parts = line.split('\t')
        if len(parts) < 2:
            return
        
        directive = parts[0]
        if directive == '#fields':
            self.field_names = parts[1:]
        elif directive == '#types':
            self.field_types = parts[1:]
    
    def _parse_tsv_line(self, line: str) -> Dict:
        values = line.split('\t')
        record = {}
        
        for i, field in enumerate(self.field_names):
            if i < len(values):
                value = values[i]
                # '-' and the like are empty
                if value == '-' or value == '(empty)':
                    record[field] = None
                else:
                    record[field] = self._convert_value(field, value)
            else:
                record[field] = None
        
        return record
    
    def _convert_value(self, field: str, value: str) -> Any:
        # timestamp column
        if field == 'ts':
            try:
                return float(value)
            except:
                return value
        
        # Convert port list to int
        if field in ['id.orig_p', 'id.resp_p', 'port_num', 'port']:
            try:
                return int(value)
            except:
                return value
        
        # IP just keeps the string
        if field in ['id.orig_h', 'id.resp_h', 'host', 'id.orig_h', 'id.resp_h']:
            return value
        
        # T/F to Boolean
        if value == 'T':
            return True
        if value == 'F':
            return False
        
        return value


class EnhancedAssetExtractor:
    
    def __init__(self, pending_ips: Set[str] = None):
        # One IP, a bunch of fields, multiple logs piled on top of one another
        self.assets: Dict[str, Dict] = defaultdict(lambda: {
            "ports": set(),
            "services": set(),
            "conn_count": 0,
            "first_seen": None,
            "last_seen": None,
            "mac": None,
            "hostname": None,
            "user_agents": set(),
            "software": [],
            "os_guess": None,
            "os_version": None,
            "architecture": None,
            "device_type": None,
            "tls_versions": set(),
            "ssl_certs": [],
        })
        self.dns_mappings: Dict[str, str] = {}  # IP corresponding host name
        self.pending_ips = pending_ips  # Pending IP passed in from outside
        
    def get_or_create_asset(self, ip: str) -> Dict:
        return self.assets[ip]
    
    def extract_from_conn_log(self, lines: List[str], parser: ZeekLogParser):
        for line in lines:
            record = parser.parse_line(line)
            if not record:
                continue
            
            orig_h = record.get('id.orig_h')
            resp_h = record.get('id.resp_h')
            resp_p = record.get('id.resp_p')
            proto = record.get('proto', 'tcp')
            service = record.get('service', '')
            ts = record.get('ts')
            conn_state = record.get('conn_state', '')
            
            if not resp_h or not resp_p:
                continue
            
            # Only remember the port of the imaging service (<49152)
            if isinstance(resp_p, int) and resp_p < 49152:
                # Mark new IPs to be reported
                if self.pending_ips is not None:
                    self.pending_ips.add(resp_h)
                valid_states = ['SF', 'S1', 'S2', 'S3', 'S0', 'SH', 'SHR', 
                               'RSTO', 'RSTR', 'RSTRH', 'REJ', '']
                if conn_state in valid_states or not conn_state:
                    asset = self.get_or_create_asset(resp_h)
                    asset["ports"].add(resp_p)
                    asset["conn_count"] += 1
                    
                    if service and service != '-':
                        asset["services"].add((resp_p, proto, service))
                    
                    if ts:
                        if not asset["first_seen"] or ts < asset["first_seen"]:
                            asset["first_seen"] = ts
                        if not asset["last_seen"] or ts > asset["last_seen"]:
                            asset["last_seen"] = ts
    
    def extract_from_http_log(self, lines: List[str], parser: ZeekLogParser):
        for line in lines:
            record = parser.parse_line(line)
            if not record:
                continue
            
            orig_h = record.get('id.orig_h')
            user_agent = record.get('user_agent')
            host = record.get('host')  # HTTP Host header
            
            if orig_h:
                asset = self.get_or_create_asset(orig_h)
                if self.pending_ips is not None:
                    self.pending_ips.add(orig_h)
                
                if user_agent and user_agent != '-':
                    asset["user_agents"].add(user_agent)
                    # UA guessing system
                    os_details = self._extract_os_details(user_agent)
                    if os_details["os"]:
                        asset["os_guess"] = os_details["os"]
                        if os_details["os_version"]:
                            asset["os_version"] = os_details["os_version"]
                        if os_details["architecture"]:
                            asset["architecture"] = os_details["architecture"]
                        print(f"    [HTTP-UA] {orig_h}: OS={os_details['os']}, Ver={os_details['os_version']}, Arch={os_details['architecture']}")
                
                # The Host header can be used as the host name.
                if host and host != '-' and not asset["hostname"]:
                    # Pure IP Host does not require
                    if not re.match(r'^\d+\.\d+\.\d+\.\d+$', host):
                        asset["hostname"] = host
                        print(f"    [HTTP-Host] {orig_h}: {host}")
    
    def extract_from_software_log(self, lines: List[str], parser: ZeekLogParser):
        for line in lines:
            record = parser.parse_line(line)
            if not record:
                continue
            
            host = record.get('host')
            name = record.get('name')
            software_type = record.get('software_type')
            unparsed_version = record.get('unparsed_version', '')
            
            if host and name:
                asset = self.get_or_create_asset(host)
                if self.pending_ips is not None:
                    self.pending_ips.add(host)
                
                software_info = {
                    "name": name,
                    "type": software_type,
                    "version": unparsed_version[:100]  # Limit length
                }
                
                # Don't add it repeatedly
                if software_info not in asset["software"]:
                    asset["software"].append(software_info)
                
                # Find UA again in the software log
                if unparsed_version and 'Mozilla' in unparsed_version:
                    os_details = self._extract_os_details(unparsed_version)
                    if os_details["os"]:
                        asset["os_guess"] = os_details["os"]
                        if os_details["os_version"]:
                            asset["os_version"] = os_details["os_version"]
                        if os_details["architecture"]:
                            asset["architecture"] = os_details["architecture"]
                        print(f"    [SOFTWARE] {host}: {name} | OS={os_details['os']}, Ver={os_details['os_version']}, Arch={os_details['architecture']}")
    
    def extract_from_dns_log(self, lines: List[str], parser: ZeekLogParser):
        for line in lines:
            record = parser.parse_line(line)
            if not record:
                continue
            
            orig_h = record.get('id.orig_h')
            query = record.get('query')
            answers = record.get('answers', [])
            
            # Who checked the DNS?
            if orig_h and query and query != '-':
                asset = self.get_or_create_asset(orig_h)
                if self.pending_ips is not None:
                    self.pending_ips.add(orig_h)
                # If you don’t have a name yet, use the domain name to guess it.
                if not asset["hostname"]:
                    # Common domain names skipped by major manufacturers
                    common_domains = ['google.com', 'microsoft.com', 'apple.com', 
                                     'baidu.com', 'qq.com', 'alibaba.com']
                    if not any(cd in query for cd in common_domains):
                        # Make do with the first section of the domain name
                        pass
            
            # A record and write it down
            if query and answers:
                for answer in answers:
                    if re.match(r'^\d+\.\d+\.\d+\.\d+$', str(answer)):
                        self.dns_mappings[answer] = query
    
    def extract_from_known_services(self, lines: List[str], parser: ZeekLogParser):
        for line in lines:
            record = parser.parse_line(line)
            if not record:
                continue
            
            host = record.get('host')
            port_num = record.get('port_num')
            port_proto = record.get('port_proto', 'tcp')
            service = record.get('service', [])
            
            if host and port_num:
                asset = self.get_or_create_asset(host)
                if self.pending_ips is not None:
                    self.pending_ips.add(host)
                asset["ports"].add(port_num)
                
                # Supplementary service name
                if service:
                    for svc in service:
                        service_tuple = (port_num, port_proto, svc)
                        asset["services"].add(service_tuple)
    
    def extract_from_ssl_log(self, lines: List[str], parser: ZeekLogParser):
        for line in lines:
            record = parser.parse_line(line)
            if not record:
                continue
            
            orig_h = record.get('id.orig_h')  # Client
            resp_h = record.get('id.resp_h')  # Server
            version = record.get('version')
            server_name = record.get('server_name')  # SNI
            
            # Note TLS version
            if resp_h:
                asset = self.get_or_create_asset(resp_h)
                if self.pending_ips is not None:
                    self.pending_ips.add(resp_h)
                if version and version != '-':
                    asset["tls_versions"].add(version)
                
                # Digging out station names in SNI
                if server_name and server_name != '-' and not asset["hostname"]:
                    asset["hostname"] = server_name
                    print(f"    [SSL-SNI] {resp_h} -> {server_name}")
            
            # The client also makes a note
            if orig_h:
                asset = self.get_or_create_asset(orig_h)
                if self.pending_ips is not None:
                    self.pending_ips.add(orig_h)
                if version and version != '-':
                    asset["tls_versions"].add(version)
    
    def _extract_os_details(self, user_agent: str) -> Dict[str, Optional[str]]:
        result = {"os": None, "os_version": None, "architecture": None}
        
        if not user_agent:
            return result
        
        ua = user_agent.lower()
        
        # Guess the architecture
        if 'x86_64' in ua or 'win64' in ua or 'x64' in ua:
            result["architecture"] = "x86_64"
        elif 'arm64' in ua or 'aarch64' in ua:
            result["architecture"] = "arm64"
        elif 'arm' in ua:
            result["architecture"] = "arm"
        
        # Windows
        if 'windows nt 10.0' in ua:
            result["os"] = "Windows"
            result["os_version"] = "10/11"
        elif 'windows nt 6.3' in ua:
            result["os"] = "Windows"
            result["os_version"] = "8.1"
        elif 'windows nt 6.2' in ua:
            result["os"] = "Windows"
            result["os_version"] = "8"
        elif 'windows nt 6.1' in ua:
            result["os"] = "Windows"
            result["os_version"] = "7"
        elif 'windows' in ua:
            result["os"] = "Windows"
        
        # macOS
        elif 'mac os x 10_15' in ua or 'mac os x 10.15' in ua:
            result["os"] = "macOS"
            result["os_version"] = "10.15 (Catalina)"
        elif 'mac os x 10_14' in ua or 'mac os x 10.14' in ua:
            result["os"] = "macOS"
            result["os_version"] = "10.14 (Mojave)"
        elif 'mac os x 10_13' in ua or 'mac os x 10.13' in ua:
            result["os"] = "macOS"
            result["os_version"] = "10.13 (High Sierra)"
        elif 'mac os x' in ua:
            result["os"] = "macOS"
            mac_match = re.search(r'mac os x ([0-9_]+)', ua, re.IGNORECASE)
            if mac_match:
                result["os_version"] = mac_match.group(1).replace('_', '.')
        elif 'macintosh' in ua:
            result["os"] = "macOS"
        
        # iOS
        elif 'iphone' in ua or 'ipad' in ua or 'ipod' in ua:
            result["os"] = "iOS"
            ios_match = re.search(r'os (\d+)[_\d]* like mac os', ua)
            if ios_match:
                result["os_version"] = ios_match.group(1)
        
        # Android
        elif 'android' in ua:
            result["os"] = "Android"
            android_match = re.search(r'android ([0-9.]+)', ua)
            if android_match:
                result["os_version"] = android_match.group(1)
        
        # Linux
        elif 'linux' in ua:
            result["os"] = "Linux"
        
        return result
    
    def _guess_os_from_ua(self, user_agent: str) -> Optional[str]:
        details = self._extract_os_details(user_agent)
        return details["os"]
    
    def get_enriched_assets(self) -> Dict[str, Dict]:
        # DNS table backfill hostname
        for ip, hostname in self.dns_mappings.items():
            if ip in self.assets and not self.assets[ip]["hostname"]:
                self.assets[ip]["hostname"] = hostname
        
        return dict(self.assets)


class EnhancedRealtimeProcessor:
    
    def __init__(self, log_dir: str, api_url: str, interval: int = 5):
        self.log_dir = Path(log_dir)
        self.api_url = api_url
        self.interval = interval
        self.file_positions: Dict[str, int] = {}
        self.parsers: Dict[str, ZeekLogParser] = {}
        
        # New IPs emerging this round (don’t hit them again and again)
        self.pending_ips: Set[str] = set()
        
        self.extractor = EnhancedAssetExtractor(pending_ips=self.pending_ips)
        
        self.stats = {
            "total_assets": 0,
            "new_assets": 0,
            "updated_assets": 0,
            "start_time": datetime.now()
        }
        self._idle_rounds = 0
        
        self.log_dir.mkdir(parents=True, exist_ok=True)
    
    def check_api(self) -> bool:
        try:
            resp = requests.get(f"{self.api_url}/health", timeout=5)
            return resp.status_code == 200
        except:
            return False
    
    def read_new_lines(self, file_path: Path) -> List[str]:
        file_key = str(file_path)
        last_position = self.file_positions.get(file_key, 0)
        new_lines = []
        
        try:
            current_size = file_path.stat().st_size
            
            if current_size < last_position:
                last_position = 0
                if file_key in self.parsers:
                    del self.parsers[file_key]
            
            if current_size > last_position:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    f.seek(last_position)
                    
                    if last_position > 0:
                        f.readline()
                    
                    for line in f:
                        new_lines.append(line.rstrip('\n'))
                
                self.file_positions[file_key] = current_size
        
        except Exception as e:
            print(f"[WARNING] Failed to read file {file_path}: {e}")
        
        return new_lines
    
    def determine_asset_type(self, asset_info: Dict) -> str:
        ports = asset_info.get("ports", set())
        services = asset_info.get("services", set())
        
        # Service name mapping
        service_names = {s[2].lower() for s in services if len(s) > 2}
        
        web_ports = {80, 443, 8080, 8443, 8000, 3000, 5000, 9000}
        db_ports = {3306, 5432, 6379, 27017, 1433, 1521, 3307, 9200, 9300}
        ssh_ports = {22, 3389}
        mail_ports = {25, 587, 465, 993, 995, 110, 143}
        file_ports = {21, 22, 445, 139, 2049, 9000}
        
        # Guess the type by service name
        if any(s in service_names for s in ['mysql', 'postgresql', 'redis', 'mongodb', 'mssql', 'oracle']):
            return "database"
        elif any(s in service_names for s in ['http', 'https', 'nginx', 'apache', 'iis']):
            return "web_service"
        elif any(s in service_names for s in ['ssh', 'rdp', 'vnc']):
            return "server"
        elif any(s in service_names for s in ['dns', 'dhcp', 'ntp']):
            return "network_device"
        
        # Guess the type by port
        if ports & db_ports:
            return "database"
        elif ports & web_ports and len(ports) > 2:
            return "web_service"
        elif ports & web_ports:
            return "web_service"
        elif ports & ssh_ports:
            return "server"
        elif ports & mail_ports:
            return "server"
        elif ports & {53, 123, 161}:
            return "network_device"
        elif len(ports) > 5:
            return "server"
        else:
            return "endpoint"
    
    def asset_exists(self, ip: str) -> Optional[str]:
        try:
            resp = requests.get(
                f"{self.api_url}/api/v1/assets",
                params={"limit": 1000},
                timeout=10
            )
            if resp.status_code == 200:
                data = resp.json()
                assets = data.get('assets', [])
                for asset in assets:
                    if asset.get('primary_ip') == ip:
                        return asset.get('id')
                    for iface in asset.get('network_interfaces', []):
                        if iface.get('ip_address') == ip:
                            return asset.get('id')
        except Exception as e:
            print(f"  [WARNING] Failed to check asset existence: {e}")
        return None
    
    def create_or_update_asset(self, ip: str, info: Dict) -> tuple[bool, str]:
        asset_type = self.determine_asset_type(info)
        
        # List of services
        services = []
        for port, proto, service_name in info.get("services", []):
            services.append({
                "port": port,
                "protocol": proto,
                "service_name": service_name if service_name != '-' else "unknown"
            })
        
        # Just write down the port but no name.
        for port in info.get("ports", set()):
            if not any(s["port"] == port for s in services):
                services.append({
                    "port": port,
                    "protocol": "tcp",
                    "service_name": "unknown"
                })
        
        # Timestamp
        first_seen = info.get('first_seen')
        if first_seen:
            first_seen_str = datetime.fromtimestamp(first_seen).strftime('%Y-%m-%d %H:%M:%S')
        else:
            first_seen_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        
        # Give a display name
        hostname = info.get('hostname')
        if hostname:
            name = hostname
        else:
            name = f"discovered-{ip.replace('.', '-')}"
        
        # System information gathered together
        os_guess = info.get('os_guess')
        os_version = info.get('os_version')
        architecture = info.get('architecture')
        
        # Tag
        tags = ["auto-discovered", "zeek", "realtime"]
        if info.get('user_agents'):
            tags.append("has-http")
        if info.get('software'):
            tags.append("software-detected")
        
        asset_data = {
            "name": name,
            "asset_type": asset_type,
            "status": "active",
            "primary_ip": ip,
            "primary_mac": info.get("mac"),
            "description": f"Zeek enhanced capture at {first_seen_str}",
            "services": services,
            "tags": tags,
            "discovery_method": "passive_traffic",
            "discovery_source": "zeek-enhanced",
            "operating_system": os_guess,
            "os_version": os_version,
            "architecture": architecture,
            "confidence_score": min(0.5 + len(services) * 0.05, 0.9)
        }
        
        # Does Curry have
        existing_id = self.asset_exists(ip)
        
        try:
            if existing_id:
                # Update as soon as possible
                resp = requests.put(
                    f"{self.api_url}/api/v1/assets/{existing_id}",
                    json=asset_data,
                    headers={"Content-Type": "application/json"},
                    timeout=10
                )
                if resp.status_code in (200, 201):
                    return True, 'updated'
            else:
                # If not, create a new one
                resp = requests.post(
                    f"{self.api_url}/api/v1/assets",
                    json=asset_data,
                    headers={"Content-Type": "application/json"},
                    timeout=10
                )
                if resp.status_code in (200, 201):
                    return True, 'created'
            
            print(f"  [ERROR] API error {resp.status_code}: {resp.text[:200]}")
            return False, 'failed'
        except Exception as e:
            print(f"  [ERROR] Failed to create/update asset {ip}: {e}")
            return False, 'failed'
    
    def process_log_file(self, log_file: Path) -> int:
        file_key = str(log_file)
        
        # Parser singleton
        if file_key not in self.parsers:
            self.parsers[file_key] = ZeekLogParser()
        parser = self.parsers[file_key]
        
        lines = self.read_new_lines(log_file)
        
        if not lines:
            return 0
        
        print(f"[PROCESS] {log_file.name}: +{len(lines)} lines")
        
        # Distribute by log type
        if log_file.name.startswith("conn"):
            self.extractor.extract_from_conn_log(lines, parser)
        elif log_file.name.startswith("http"):
            self.extractor.extract_from_http_log(lines, parser)
        elif log_file.name.startswith("software"):
            self.extractor.extract_from_software_log(lines, parser)
        elif log_file.name.startswith("dns"):
            self.extractor.extract_from_dns_log(lines, parser)
        elif log_file.name.startswith("known_services"):
            self.extractor.extract_from_known_services(lines, parser)
        elif log_file.name.startswith("ssl"):
            self.extractor.extract_from_ssl_log(lines, parser)
        
        return len(lines)
    
    def flush_assets(self) -> Dict[str, int]:
        # Only push new IPs in this round
        assets = self.extractor.get_enriched_assets()
        results = {'created': 0, 'updated': 0, 'failed': 0}
        
        # Only process pending in this round
        ips_to_process = self.pending_ips.copy()
        
        for ip in ips_to_process:
            if ip not in assets:
                continue
            info = assets[ip]
            success, action = self.create_or_update_asset(ip, info)
            if success:
                # description field
                hostname = info.get('hostname', '')
                os_info = info.get('os_guess', '')
                os_ver = info.get('os_version', '')
                arch = info.get('architecture', '')
                
                desc_parts = []
                if hostname:
                    desc_parts.append(f"host={hostname}")
                if os_info:
                    os_str = os_info
                    if os_ver:
                        os_str += f" {os_ver}"
                    if arch:
                        os_str += f" ({arch})"
                    desc_parts.append(f"OS={os_str}")
                
                desc = ", ".join(desc_parts) if desc_parts else "N/A"
                
                if action == 'created':
                    results['created'] += 1
                    self.stats['new_assets'] += 1
                    print(f"  [NEW] {ip} ({len(info['ports'])} ports) | {desc}")
                elif action == 'updated':
                    results['updated'] += 1
                    self.stats['updated_assets'] += 1
                    print(f"  [UPD] {ip} ({len(info['ports'])} ports) | {desc}")
            else:
                results['failed'] += 1
        
        # Clear this round of pending, don’t throw away the cache
        # Port services will continue to be used cumulatively
        self.pending_ips.clear()
        
        return results
    
    def run(self):
        print("=" * 70)
        print("  Enhanced Zeek Real-time Log Processor")
        print("  Supports: conn.log, http.log, software.log, dns.log, ssl.log")
        print("=" * 70)
        print(f"[CONFIG] Log directory: {self.log_dir.absolute()}")
        print(f"[CONFIG] API URL: {self.api_url}")
        print(f"[CONFIG] Check interval: {self.interval} seconds")
        print("")
        
        # Test the API
        print("[CHECK] Checking API connection...")
        if not self.check_api():
            print("[ERROR] API service not ready. Please ensure services are started:")
            print("  docker compose up -d")
            sys.exit(1)
        print("[OK] API connection normal\n")
        
        print("[RUNNING] Starting real-time monitoring...")
        print("Hint: Zeek must write logs under this dir (JSON conn.log needs id.* flatten — fixed in parser).")
        print("      e.g. ./scripts/macos/run_capture_pipeline.sh  OR  zeek from data/logs/zeek")
        print("      Press Ctrl+C to stop\n")
        
        try:
            while True:
                total_lines = 0
                
                # Log type priority
                log_types = ['conn', 'http', 'software', 'dns', 'known_services', 'ssl']
                
                for log_type in log_types:
                    for log_file in self.log_dir.glob(f"{log_type}*.log"):
                        total_lines += self.process_log_file(log_file)
                
                if total_lines == 0:
                    self._idle_rounds += 1
                    if self._idle_rounds == 1 or self._idle_rounds % 12 == 0:
                        conn_files = list(self.log_dir.glob("conn*.log"))
                        print(
                            f"[SCAN] No new log lines this round "
                            f"({len(conn_files)} conn file(s); Zeek writing to {self.log_dir.absolute()}?)"
                        )
                else:
                    self._idle_rounds = 0
                
                # Push the API once at the end of each round
                if total_lines > 0:
                    print(f"[FLUSH] Writing to API...")
                    results = self.flush_assets()
                    
                    elapsed = (datetime.now() - self.stats["start_time"]).total_seconds()
                    print(f"\n[INFO] This round: +{results['created']} new, +{results['updated']} updated | "
                          f"Total: {self.stats['new_assets']} new, {self.stats['updated_assets']} updated | "
                          f"Runtime: {elapsed:.0f}s\n")
                
                time.sleep(self.interval)
        
        except KeyboardInterrupt:
            elapsed = (datetime.now() - self.stats["start_time"]).total_seconds()
            print("\n" + "=" * 70)
            print("  Statistics")
            print("=" * 70)
            print(f"Runtime: {elapsed:.0f} seconds")
            print(f"New assets discovered: {self.stats['new_assets']}")
            print(f"Assets updated: {self.stats['updated_assets']}")
            print("\n[STOP] Stopped")


def main():
    parser = argparse.ArgumentParser(description='Enhanced Zeek Real-time Log Processor')
    parser.add_argument('--log-dir', default='./data/logs/zeek',
                       help='Zeek log directory (default: ./data/logs/zeek)')
    parser.add_argument('--api', default='http://localhost:8000',
                       help='API URL (default: http://localhost:8000)')
    parser.add_argument('--interval', type=int, default=5,
                       help='Check interval in seconds (default: 5)')
    
    args = parser.parse_args()
    
    processor = EnhancedRealtimeProcessor(
        log_dir=args.log_dir,
        api_url=args.api,
        interval=args.interval
    )
    processor.run()


if __name__ == "__main__":
    main()
