# collector single test

import os
import sys
import json
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

# Add project root directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.collector.zeek_collector import (
    ZeekLogParser, ZeekCollector, ZeekConnRecord,
    ZeekDNSRecord, ZeekHTTPRecord, ZeekSSLRecord
)
from src.collector.packet_parser import PacketParser, FlowAggregator
from src.collector.asset_extractor import AssetExtractor
from src.repository.models import AssetType, DiscoveryMethod


class TestZeekLogParser(unittest.TestCase):
    
    def setUp(self):
        self.parser = ZeekLogParser()
        self.temp_dir = tempfile.mkdtemp()
    
    def tearDown(self):
        # Clean temporary files
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_parse_json_format(self):
        log_content = """{"ts":1704067200.0,"uid":"C1","id.orig_h":"192.168.1.1","id.orig_p":12345,"id.resp_h":"192.168.1.2","id.resp_p":80,"proto":"tcp","service":"http"}
{"ts":1704067201.0,"uid":"C2","id.orig_h":"192.168.1.1","id.orig_p":12346,"id.resp_h":"192.168.1.3","id.resp_p":443,"proto":"tcp","service":"ssl"}"""
        
        log_file = Path(self.temp_dir) / "conn.log"
        log_file.write_text(log_content)
        
        records = list(self.parser.parse_file(str(log_file)))
        
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["id.orig_h"], "192.168.1.1")
        self.assertEqual(records[0]["id.resp_p"], 80)
        self.assertEqual(records[1]["service"], "ssl")
    
    def test_parse_tsv_format(self):
        log_content = """#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice
#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tstring
1704067200.0\tC1\t192.168.1.1\t12345\t192.168.1.2\t80\ttcp\thttp
1704067201.0\tC2\t192.168.1.1\t12346\t192.168.1.3\t443\ttcp\tssl"""
        
        log_file = Path(self.temp_dir) / "conn.log"
        log_file.write_text(log_content)
        
        records = list(self.parser.parse_file(str(log_file)))
        
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["id.orig_h"], "192.168.1.1")
        self.assertEqual(records[0]["proto"], "tcp")
    
    def test_parse_nonexistent_file(self):
        records = list(self.parser.parse_file("/nonexistent/file.log"))
        self.assertEqual(len(records), 0)


class TestZeekConnRecord(unittest.TestCase):
    
    def test_from_dict(self):
        data = {
            "ts": "1704067200.0",
            "uid": "C1",
            "id.orig_h": "192.168.1.1",
            "id.orig_p": "12345",
            "id.resp_h": "192.168.1.2",
            "id.resp_p": "80",
            "proto": "tcp",
            "service": "http",
            "duration": "1.5",
            "orig_bytes": "100",
            "resp_bytes": "200",
            "conn_state": "SF",
            "orig_l2_addr": "00:11:22:33:44:55",
            "resp_l2_addr": "00:11:22:33:44:66"
        }
        
        record = ZeekConnRecord.from_dict(data)
        
        self.assertEqual(record.uid, "C1")
        self.assertEqual(record.id_orig_h, "192.168.1.1")
        self.assertEqual(record.id_resp_p, 80)
        self.assertEqual(record.proto, "tcp")
        self.assertEqual(record.service, "http")
        self.assertEqual(record.duration, 1.5)
        self.assertEqual(record.orig_l2_addr, "00:11:22:33:44:55")
        self.assertEqual(record.resp_l2_addr, "00:11:22:33:44:66")
    
    def test_from_dict_optional_fields(self):
        data = {
            "ts": "1704067200.0",
            "uid": "C1",
            "id.orig_h": "192.168.1.1",
            "id.orig_p": "12345",
            "id.resp_h": "192.168.1.2",
            "id.resp_p": "80",
            "proto": "tcp"
        }
        
        record = ZeekConnRecord.from_dict(data)
        
        self.assertIsNone(record.service)
        self.assertIsNone(record.duration)


class TestZeekDNSRecord(unittest.TestCase):
    
    def test_from_dict(self):
        data = {
            "ts": "1704067200.0",
            "uid": "D1",
            "id.orig_h": "192.168.1.1",
            "id.orig_p": "12345",
            "id.resp_h": "8.8.8.8",
            "id.resp_p": "53",
            "proto": "udp",
            "query": "example.com",
            "qtype_name": "A",
            "answers": ["93.184.216.34", "93.184.216.35"]
        }
        
        record = ZeekDNSRecord.from_dict(data)
        
        self.assertEqual(record.query, "example.com")
        self.assertEqual(record.qtype, "A")
        self.assertEqual(len(record.answers), 2)


class TestZeekHTTPRecord(unittest.TestCase):
    
    def test_from_dict(self):
        data = {
            "ts": "1704067200.0",
            "uid": "H1",
            "id.orig_h": "192.168.1.1",
            "id.orig_p": "12345",
            "id.resp_h": "93.184.216.34",
            "id.resp_p": "80",
            "method": "GET",
            "host": "example.com",
            "uri": "/index.html",
            "user_agent": "Mozilla/5.0",
            "status_code": "200",
            "server": "nginx/1.18.0"
        }
        
        record = ZeekHTTPRecord.from_dict(data)
        
        self.assertEqual(record.method, "GET")
        self.assertEqual(record.host, "example.com")
        self.assertEqual(record.status_code, 200)
        self.assertEqual(record.server, "nginx/1.18.0")


class TestZeekSSLRecord(unittest.TestCase):
    
    def test_from_dict(self):
        data = {
            "ts": "1704067200.0",
            "uid": "S1",
            "id.orig_h": "192.168.1.1",
            "id.orig_p": "12345",
            "id.resp_h": "93.184.216.34",
            "id.resp_p": "443",
            "version": "TLSv1.2",
            "cipher": "ECDHE-RSA-AES128-GCM-SHA256",
            "server_name": "example.com",
            "cert_subject": "/CN=example.com",
            "cert_issuer": "/C=US/O=DigiCert Inc"
        }
        
        record = ZeekSSLRecord.from_dict(data)
        
        self.assertEqual(record.version, "TLSv1.2")
        self.assertEqual(record.server_name, "example.com")
        self.assertEqual(record.cert_subject, "/CN=example.com")


class TestAssetExtractor(unittest.TestCase):
    
    def setUp(self):
        self.extractor = AssetExtractor()
    
    def test_from_zeek_conn(self):
        record = ZeekConnRecord(
            ts=datetime.now(),
            uid="C1",
            id_orig_h="192.168.1.1",
            id_orig_p=12345,
            id_resp_h="192.168.1.2",
            id_resp_p=80,
            proto="tcp",
            service="http",
            resp_l2_addr="00:11:22:33:44:55"
        )
        
        asset = self.extractor.from_zeek_conn(record)
        
        self.assertIsNotNone(asset)
        self.assertEqual(asset.primary_ip, "192.168.1.2")
        self.assertEqual(asset.primary_mac, "00:11:22:33:44:55")
        self.assertEqual(asset.asset_type, AssetType.WEB_SERVICE)
        self.assertEqual(asset.discovery_method, DiscoveryMethod.PASSIVE_TRAFFIC)
        self.assertEqual(len(asset.services), 1)
        self.assertEqual(asset.services[0].port, 80)
    
    def test_from_zeek_conn_invalid(self):
        record = ZeekConnRecord(
            ts=datetime.now(),
            uid="C1",
            id_orig_h="192.168.1.1",
            id_orig_p=12345,
            id_resp_h="255.255.255.255",  # broadcast address
            id_resp_p=80,
            proto="tcp"
        )
        
        asset = self.extractor.from_zeek_conn(record)
        self.assertIsNone(asset)
    
    def test_from_zeek_http(self):
        record = ZeekHTTPRecord(
            ts=datetime.now(),
            uid="H1",
            id_orig_h="192.168.1.1",
            id_orig_p=12345,
            id_resp_h="93.184.216.34",
            id_resp_p=80,
            method="GET",
            host="example.com",
            uri="/",
            server="nginx/1.18.0"
        )
        
        asset = self.extractor.from_zeek_http(record)
        
        self.assertIsNotNone(asset)
        self.assertEqual(asset.hostname, "example.com")
        self.assertEqual(asset.name, "example.com")
        self.assertEqual(asset.asset_type, AssetType.WEB_SERVICE)
        self.assertEqual(asset.services[0].banner, "nginx/1.18.0")
    
    def test_from_zeek_ssl(self):
        record = ZeekSSLRecord(
            ts=datetime.now(),
            uid="S1",
            id_orig_h="192.168.1.1",
            id_orig_p=12345,
            id_resp_h="93.184.216.34",
            id_resp_p=443,
            version="TLSv1.2",
            server_name="example.com"
        )
        
        asset = self.extractor.from_zeek_ssl(record)
        
        self.assertIsNotNone(asset)
        self.assertEqual(asset.hostname, "example.com")
        self.assertEqual(asset.services[0].service_name, "https")
    
    def test_infer_asset_type(self):
        # Database port
        self.assertEqual(
            self.extractor._infer_asset_type(3306, None, None),
            AssetType.DATABASE
        )
        
        # Web service port
        self.assertEqual(
            self.extractor._infer_asset_type(80, None, None),
            AssetType.WEB_SERVICE
        )
        self.assertEqual(
            self.extractor._infer_asset_type(443, None, None),
            AssetType.WEB_SERVICE
        )
        
        # Application service port (high port)
        self.assertEqual(
            self.extractor._infer_asset_type(8080, None, None),
            AssetType.WEB_SERVICE
        )
        
        # Service name detection
        self.assertEqual(
            self.extractor._infer_asset_type(None, "mysql", None),
            AssetType.DATABASE
        )
    
    def test_guess_os_from_ttl(self):
        self.assertEqual(
            self.extractor._guess_os_from_ttl(64),
            "Linux/Unix"
        )
        self.assertEqual(
            self.extractor._guess_os_from_ttl(128),
            "Windows"
        )
        self.assertEqual(
            self.extractor._guess_os_from_ttl(255),
            "Cisco/Network Device"
        )
    
    def test_handler_registration(self):
        received_assets = []
        
        def handler(asset):
            received_assets.append(asset)
        
        self.extractor.register_handler(handler)
        self.assertEqual(len(self.extractor._handlers), 1)
        
        # Trigger asset discovery
        record = ZeekConnRecord(
            ts=datetime.now(),
            uid="C1",
            id_orig_h="192.168.1.1",
            id_orig_p=12345,
            id_resp_h="192.168.1.2",
            id_resp_p=80,
            proto="tcp"
        )
        self.extractor.from_zeek_conn(record)
        
        self.assertEqual(len(received_assets), 1)


class TestFlowAggregator(unittest.TestCase):
    
    def setUp(self):
        self.aggregator = FlowAggregator(timeout_seconds=300)
    
    def test_add_packet_new_flow(self):
        from src.collector.packet_parser import ParsedPacket, ProtocolType
        
        packet = ParsedPacket(
            timestamp=datetime.now(),
            src_ip="192.168.1.1",
            dst_ip="192.168.1.2",
            src_port=12345,
            dst_port=80,
            protocol=ProtocolType.TCP,
            payload_size=100
        )
        
        flow = self.aggregator.add_packet(packet)
        
        # If it's half-open, just pretend it's not there
        self.assertIsNone(flow)
        
        # Check activity flow
        self.assertEqual(len(self.aggregator.get_all_flows()), 1)
    
    def test_detect_service(self):
        from src.collector.packet_parser import ParsedPacket, ProtocolType
        
        # HTTP service
        packet = ParsedPacket(
            timestamp=datetime.now(),
            dst_ip="192.168.1.2",
            dst_port=80,
            protocol=ProtocolType.TCP,
            http_host="example.com"
        )
        
        service = self.aggregator._detect_service(packet)
        self.assertEqual(service, "HTTP")
        
        # port mapping
        packet2 = ParsedPacket(
            timestamp=datetime.now(),
            dst_ip="192.168.1.2",
            dst_port=22,
            protocol=ProtocolType.TCP
        )
        
        service2 = self.aggregator._detect_service(packet2)
        self.assertEqual(service2, "SSH")


class TestIntegration(unittest.TestCase):
    
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.extractor = AssetExtractor()
    
    def tearDown(self):
        import shutil
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    def test_zeek_to_asset_pipeline(self):
        # Fake log
        log_content = """{"ts":1704067200.0,"uid":"C1","id.orig_h":"192.168.1.1","id.orig_p":12345,"id.resp_h":"192.168.1.2","id.resp_p":80,"proto":"tcp","service":"http"}
{"ts":1704067201.0,"uid":"C2","id.orig_h":"192.168.1.1","id.orig_p":12346,"id.resp_h":"192.168.1.2","id.resp_p":443,"proto":"tcp","service":"ssl"}
{"ts":1704067202.0,"uid":"C3","id.orig_h":"192.168.1.1","id.orig_p":12347,"id.resp_h":"192.168.1.3","id.resp_p":3306,"proto":"tcp","service":"mysql"}"""
        
        log_file = Path(self.temp_dir) / "conn.log"
        log_file.write_text(log_content)
        
        # collector
        collector = ZeekCollector(log_path=self.temp_dir)
        
        # Collect discovered assets
        discovered_assets = []
        
        def handler(log_type, record):
            if "conn" in log_type:
                try:
                    conn_record = ZeekConnRecord.from_dict(record)
                    asset = self.extractor.from_zeek_conn(conn_record)
                    if asset:
                        discovered_assets.append(asset)
                except Exception as e:
                    pass
        
        collector.register_handler(handler)
        
        # Process historical logs
        for item in collector.process_historical_logs():
            handler(item["log_type"], item["record"])
        
        # to the result
        self.assertEqual(len(discovered_assets), 3)
        
        # pair type
        web_assets = [a for a in discovered_assets if a.asset_type == AssetType.WEB_SERVICE]
        db_assets = [a for a in discovered_assets if a.asset_type == AssetType.DATABASE]
        
        self.assertEqual(len(web_assets), 2)  # Ports 80 and 443
        self.assertEqual(len(db_assets), 1)   # Port 3306
        
        # to IP
        ips = {a.primary_ip for a in discovered_assets}
        self.assertEqual(ips, {"192.168.1.2", "192.168.1.3"})


def run_tests():
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Hang the Test class into the suite
    suite.addTests(loader.loadTestsFromTestCase(TestZeekLogParser))
    suite.addTests(loader.loadTestsFromTestCase(TestZeekConnRecord))
    suite.addTests(loader.loadTestsFromTestCase(TestZeekDNSRecord))
    suite.addTests(loader.loadTestsFromTestCase(TestZeekHTTPRecord))
    suite.addTests(loader.loadTestsFromTestCase(TestZeekSSLRecord))
    suite.addTests(loader.loadTestsFromTestCase(TestAssetExtractor))
    suite.addTests(loader.loadTestsFromTestCase(TestFlowAggregator))
    suite.addTests(loader.loadTestsFromTestCase(TestIntegration))
    
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    return result.wasSuccessful()


if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)
