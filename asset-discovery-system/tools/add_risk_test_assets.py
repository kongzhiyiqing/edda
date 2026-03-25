#!/usr/bin/env python3
# Create a bunch of fake assets with risky ports

import requests
import json
from datetime import datetime

API_URL = "http://localhost:8000"

def create_asset(name, ip, asset_type, services, tags=None):
    asset_data = {
        "name": name,
        "asset_type": asset_type,
        "status": "active",
        "primary_ip": ip,
        "description": f"Risk test asset - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "services": services,
        "tags": tags or ["test", "risk-assessment"],
        "discovery_method": "manual_entry",
        "discovery_source": "test-script",
        "confidence_score": 0.8
    }
    
    try:
        resp = requests.post(
            f"{API_URL}/api/v1/assets",
            json=asset_data,
            headers={"Content-Type": "application/json"},
            timeout=10
        )
        if resp.status_code in (200, 201):
            print(f"✅ Created: {name} ({ip})")
            return True
        else:
            print(f"❌ Failed: {name} - {resp.status_code}: {resp.text[:100]}")
            return False
    except Exception as e:
        print(f"❌ Error: {name} - {e}")
        return False

def main():
    print("=" * 60)
    print("Add Risk Test Assets")
    print("=" * 60)
    
    # High risk: remote control, database, etc.
    risk_assets = [
        # 22/23/3389/445
        {
            "name": "risk-server-ssh",
            "ip": "10.0.1.10",
            "type": "server",
            "services": [
                {"port": 22, "protocol": "tcp", "service_name": "ssh"},
                {"port": 80, "protocol": "tcp", "service_name": "http"}
            ],
            "risk": "high"
        },
        {
            "name": "risk-router-telnet",
            "ip": "10.0.1.11",
            "type": "network_device",
            "services": [
                {"port": 23, "protocol": "tcp", "service_name": "telnet"},
                {"port": 80, "protocol": "tcp", "service_name": "http"}
            ],
            "risk": "high"
        },
        {
            "name": "risk-windows-rdp",
            "ip": "10.0.1.12",
            "type": "server",
            "services": [
                {"port": 3389, "protocol": "tcp", "service_name": "rdp"},
                {"port": 445, "protocol": "tcp", "service_name": "smb"}
            ],
            "risk": "high"
        },
        {
            "name": "risk-fileserver-smb",
            "ip": "10.0.1.13",
            "type": "server",
            "services": [
                {"port": 445, "protocol": "tcp", "service_name": "smb"},
                {"port": 139, "protocol": "tcp", "service_name": "netbios"}
            ],
            "risk": "high"
        },
        {
            "name": "risk-bastion-ssh",
            "ip": "10.0.1.14",
            "type": "server",
            "services": [
                {"port": 22, "protocol": "tcp", "service_name": "ssh"},
                {"port": 2222, "protocol": "tcp", "service_name": "ssh-alt"}
            ],
            "risk": "high"
        },
        
        # Medium risk: email, FTP, database
        {
            "name": "risk-ftp-server",
            "ip": "10.0.2.20",
            "type": "server",
            "services": [
                {"port": 21, "protocol": "tcp", "service_name": "ftp"},
                {"port": 80, "protocol": "tcp", "service_name": "http"}
            ],
            "risk": "medium"
        },
        {
            "name": "risk-mail-smtp",
            "ip": "10.0.2.21",
            "type": "server",
            "services": [
                {"port": 25, "protocol": "tcp", "service_name": "smtp"},
                {"port": 587, "protocol": "tcp", "service_name": "submission"}
            ],
            "risk": "medium"
        },
        {
            "name": "risk-db-mysql",
            "ip": "10.0.2.22",
            "type": "database",
            "services": [
                {"port": 3306, "protocol": "tcp", "service_name": "mysql"}
            ],
            "risk": "medium"
        },
        {
            "name": "risk-db-mssql",
            "ip": "10.0.2.23",
            "type": "database",
            "services": [
                {"port": 1433, "protocol": "tcp", "service_name": "mssql"}
            ],
            "risk": "medium"
        },
        
        # Low risk: Pure Web
        {
            "name": "safe-web-server",
            "ip": "10.0.3.30",
            "type": "web_service",
            "services": [
                {"port": 80, "protocol": "tcp", "service_name": "http"},
                {"port": 443, "protocol": "tcp", "service_name": "https"}
            ],
            "risk": "low"
        }
    ]
    
    print(f"\nPreparing to add {len(risk_assets)} test assets:\n")
    
    success_count = 0
    for asset in risk_assets:
        tags = ["test", "risk-assessment", f"risk-{asset['risk']}"]
        if create_asset(
            asset["name"],
            asset["ip"],
            asset["type"],
            asset["services"],
            tags
        ):
            success_count += 1
    
    print("\n" + "=" * 60)
    print(f"Complete: {success_count}/{len(risk_assets)} assets created successfully")
    print("=" * 60)
    print("\nRisk Distribution:")
    print("  🔴 High Risk: 5 (SSH, Telnet, RDP, SMB)")
    print("  🟡 Medium Risk: 4 (FTP, SMTP, MySQL, MSSQL)")
    print("  🟢 Low Risk: 1 (HTTP/HTTPS only)")
    print("\nPlease refresh statistics page to view risk analysis results")

if __name__ == "__main__":
    main()
