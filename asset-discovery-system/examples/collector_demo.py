#!/usr/bin/env python3
# collector demo

import sys
import json
from pathlib import Path
from datetime import datetime

# Add project root directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.collector import ZeekCollector, AssetExtractor
from src.collector.asset_extractor import ZeekAssetAdapter


def create_sample_zeek_logs(log_dir: Path):
    log_dir.mkdir(parents=True, exist_ok=True)
    
    # Create conn.log (connection log)
    conn_log = log_dir / "conn.log"
    conn_log.write_text("""{"ts":1704067200.0,"uid":"C1","id.orig_h":"192.168.1.100","id.orig_p":54321,"id.resp_h":"192.168.1.1","id.resp_p":80,"proto":"tcp","service":"http","duration":1.5,"orig_bytes":450,"resp_bytes":1200,"conn_state":"SF","resp_l2_addr":"00:11:22:33:44:55"}
{"ts":1704067201.0,"uid":"C2","id.orig_h":"192.168.1.100","id.orig_p":54322,"id.resp_h":"192.168.1.1","id.resp_p":443,"proto":"tcp","service":"ssl","duration":2.0,"resp_l2_addr":"00:11:22:33:44:55"}
{"ts":1704067202.0,"uid":"C3","id.orig_h":"192.168.1.100","id.orig_p":54323,"id.resp_h":"192.168.1.2","id.resp_p":3306,"proto":"tcp","service":"mysql","duration":0.5,"resp_l2_addr":"00:11:22:33:44:66"}
{"ts":1704067203.0,"uid":"C4","id.orig_h":"192.168.1.100","id.orig_p":54324,"id.resp_h":"192.168.1.3","id.resp_p":22,"proto":"tcp","service":"ssh","duration":5.0,"resp_l2_addr":"00:11:22:33:44:77"}
{"ts":1704067204.0,"uid":"C5","id.orig_h":"192.168.1.100","id.orig_p":54325,"id.resp_h":"192.168.1.4","id.resp_p":53,"proto":"udp","service":"dns","duration":0.1}
""")
    
    # Create http.log (HTTP log)
    http_log = log_dir / "http.log"
    http_log.write_text("""{"ts":1704067200.0,"uid":"C1","id.orig_h":"192.168.1.100","id.orig_p":54321,"id.resp_h":"192.168.1.1","id.resp_p":80,"method":"GET","host":"web-server.local","uri":"/index.html","user_agent":"Mozilla/5.0","status_code":200,"server":"nginx/1.18.0"}
{"ts":1704067205.0,"uid":"C6","id.orig_h":"192.168.1.100","id.orig_p":54326,"id.resp_h":"192.168.1.1","id.resp_p":80,"method":"POST","host":"web-server.local","uri":"/api/login","status_code":200}
""")
    
    # Create ssl.log (SSL log)
    ssl_log = log_dir / "ssl.log"
    ssl_log.write_text("""{"ts":1704067201.0,"uid":"C2","id.orig_h":"192.168.1.100","id.orig_p":54322,"id.resp_h":"192.168.1.1","id.resp_p":443,"version":"TLSv1.2","cipher":"ECDHE-RSA-AES128-GCM-SHA256","server_name":"web-server.local","cert_subject":"/CN=web-server.local","cert_issuer":"/C=US/O=Let's Encrypt"}
""")
    
    # Create known_hosts.log (known hosts)
    known_hosts_log = log_dir / "known_hosts.log"
    known_hosts_log.write_text("""{"ts":1704067200.0,"host":"192.168.1.1","mac":"00:11:22:33:44:55"}
{"ts":1704067200.0,"host":"192.168.1.2","mac":"00:11:22:33:44:66"}
{"ts":1704067200.0,"host":"192.168.1.3","mac":"00:11:22:33:44:77"}
{"ts":1704067200.0,"host":"192.168.1.4"}
""")
    
    print(f"[+] Created sample logs in: {log_dir}")
    return log_dir


def demo_zeek_collector():
    print("\n" + "="*60)
    print("演示 1: Zeek 日志解析")
    print("="*60)
    
    # Create a sample log
    log_dir = Path("./demo_logs")
    create_sample_zeek_logs(log_dir)
    
    # collector
    collector = ZeekCollector(log_path=str(log_dir))
    
    # Count the number of records of each log type
    stats = {}
    for item in collector.process_historical_logs():
        log_type = item["log_type"]
        stats[log_type] = stats.get(log_type, 0) + 1
        
        # Show first few records
        if stats[log_type] <= 2:
            print(f"\n[{log_type}] {item['source_file']}")
            print(f"  Record: {json.dumps(item['record'], indent=2)[:200]}...")
    
    print(f"\n[*] Total records parsed:")
    for log_type, count in sorted(stats.items()):
        print(f"    {log_type}: {count}")


def demo_asset_extraction():
    print("\n" + "="*60)
    print("演示 2: 资产提取")
    print("="*60)
    
    log_dir = Path("./demo_logs")
    
    # Transcript Asset Extractor
    extractor = AssetExtractor(confidence_threshold=0.5)
    
    # Collect discovered assets
    discovered_assets = []
    
    def on_asset_discovered(asset):
        discovered_assets.append(asset)
        print(f"\n[+] Asset Discovered:")
        print(f"    IP: {asset.primary_ip}")
        print(f"    Type: {asset.asset_type.value}")
        print(f"    MAC: {asset.primary_mac or 'N/A'}")
        print(f"    Services: {', '.join(f'{s.port}/{s.service_name}' for s in asset.services)}")
        print(f"    Confidence: {asset.confidence_score:.2f}")
    
    extractor.register_handler(on_asset_discovered)
    
    # Create adapter
    adapter = ZeekAssetAdapter(extractor)
    
    # collector
    collector = ZeekCollector(log_path=str(log_dir))
    collector.register_handler(adapter.handle_zeek_record)
    
    # Process historical logs
    print("[*] Processing Zeek logs...")
    for item in collector.process_historical_logs():
        adapter.handle_zeek_record(item["log_type"], item["record"])
    
    # Statistical results
    print(f"\n[*] Discovery Summary:")
    print(f"    Total assets discovered: {len(discovered_assets)}")
    
    # Statistics by type
    from src.repository.models import AssetType
    type_counts = {}
    for asset in discovered_assets:
        t = asset.asset_type.value
        type_counts[t] = type_counts.get(t, 0) + 1
    
    print(f"\n    By Type:")
    for asset_type, count in sorted(type_counts.items()):
        print(f"      {asset_type}: {count}")
    
    # Deduplication statistics (by IP)
    unique_ips = set(a.primary_ip for a in discovered_assets)
    print(f"\n    Unique IPs: {len(unique_ips)}")
    print(f"    IPs: {', '.join(sorted(unique_ips))}")


def cleanup():
    import shutil
    log_dir = Path("./demo_logs")
    if log_dir.exists():
        shutil.rmtree(log_dir)
        print(f"\n[*] Cleaned up: {log_dir}")


def main():
    print("="*60)
    print("虚拟资产自动识别系统 - collector模块演示")
    print("="*60)
    
    try:
        # Run the demo
        demo_zeek_collector()
        demo_asset_extraction()
        
        print("\n" + "="*60)
        print("演示完成！")
        print("="*60)
        
    except Exception as e:
        print(f"\n[!] Error: {e}")
        import traceback
        traceback.print_exc()
    
    finally:
        # clean up
        cleanup()


if __name__ == "__main__":
    main()
