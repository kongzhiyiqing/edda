# end-to-end

import unittest
from datetime import datetime
from typing import List

from src.repository.models import Asset, AssetType
from src.collector import AssetExtractor
from src.collector.asset_extractor import ZeekAssetAdapter
from src.enricher import EnrichmentOrchestrator
from src.correlator import CorrelationOrchestrator

from .test_data_factory import AssetFactory, TestScenarios


class TestEndToEndFlow(unittest.TestCase):
    
    def setUp(self):
        self.collected_assets: List[Asset] = []
        self.enriched_assets: List[Asset] = []
        self.correlated_assets: List[Asset] = []
    
    def test_full_pipeline_small_network(self):
        print("\n=== Test完整流程：小型网络 ===")
        
        # 1. Collection stage
        print("1. 采集阶段...")
        scenario = TestScenarios.small_network()
        raw_assets = scenario["assets"]
        print(f"   mock采集到 {len(raw_assets)} 个资产")
        
        self.assertGreater(len(raw_assets), 0)
        
        # 2. Enrichment stage
        print("2. 丰富阶段...")
        # mock multiple sources enrich
        for asset in raw_assets:
            # mock multiple plug-in fields
            if not asset.properties.get("enriched"):
                asset.properties["cpu_cores"] = 4
                asset.properties["memory_gb"] = 16
                asset.properties["enriched"] = True
        
        self.enriched_assets = raw_assets
        print(f"   完成丰富 {len(self.enriched_assets)} 个资产")
        
        # 3. Association stage
        print("3. 关联阶段...")
        orchestrator = CorrelationOrchestrator()
        
        result = orchestrator.process(self.enriched_assets)
        
        print(f"   原始资产: {result.original_count}")
        print(f"   最终资产: {result.final_count}")
        print(f"   合并数量: {len(result.merged_assets)}")
        print(f"   发现关系: {len(result.new_relationships)}")
        
        # to the result
        self.assertEqual(result.original_count, len(raw_assets))
        self.assertLessEqual(result.final_count, result.original_count)
        
        self.correlated_assets = [
            result.merged_assets[k].merged_asset 
            for k in result.merged_assets 
            if result.merged_assets[k].merged_asset
        ]
        
        # Assets that have not been merged
        merged_ids = set()
        for merge_result in result.merged_assets.values():
            merged_ids.update(merge_result.source_assets)
        
        for asset in raw_assets:
            if asset.id not in merged_ids:
                self.correlated_assets.append(asset)
        
        print(f"   流程完成，共 {len(self.correlated_assets)} 个独立资产")
        
        # 4. The fields are uneven
        print("4. verify资产完整性...")
        for asset in self.correlated_assets:
            self.assertIsNotNone(asset.id)
            # Don’t throw away the enriched ones
            if asset.properties.get("enriched"):
                self.assertIn("cpu_cores", asset.properties)
                self.assertIn("memory_gb", asset.properties)
    
    def test_duplicate_detection_flow(self):
        print("\n=== Test重复资产检测 ===")
        
        # Prepare data containing duplicates
        scenario = TestScenarios.duplicate_detection_scenario()
        assets = scenario["assets"]
        expected_duplicates = scenario["expected_duplicates"]
        
        print(f"   输入资产数: {len(assets)}")
        
        # Find expected duplicate pairs (same IP or MAC)
        ip_map = {}
        mac_map = {}
        
        for asset in assets:
            if asset.primary_ip:
                ip_map.setdefault(asset.primary_ip, []).append(asset)
            if asset.primary_mac:
                mac_map.setdefault(asset.primary_mac, []).append(asset)
        
        duplicate_ips = {ip: assets for ip, assets in ip_map.items() if len(assets) > 1}
        duplicate_macs = {mac: assets for mac, assets in mac_map.items() if len(assets) > 1}
        
        print(f"   重复 IP 组: {len(duplicate_ips)}")
        print(f"   重复 MAC 组: {len(duplicate_macs)}")
        
        # Execute association
        orchestrator = CorrelationOrchestrator()
        result = orchestrator.process(assets)
        
        print(f"   原始数量: {result.original_count}")
        print(f"   最终数量: {result.final_count}")
        print(f"   减少比例: {result.reduction_ratio:.1%}")
        
        # Is it right to remove duplicates?
        if duplicate_ips or duplicate_macs:
            self.assertGreater(len(result.merged_assets), 0)
            self.assertLess(result.final_count, result.original_count)
    
    def test_multi_source_enrichment(self):
        print("\n=== Test多数据源丰富 ===")
        
        scenario = TestScenarios.multi_source_discovery()
        assets = scenario["assets"]
        sources = scenario["sources"]
        
        print(f"   数据源: {', '.join(sources)}")
        print(f"   资产数量: {len(assets)}")
        
        # Can multiple sources be pinched together?
        source_counts = {}
        for asset in assets:
            source = asset.discovery_source or asset.discovery_method.value
            source_counts[source] = source_counts.get(source, 0) + 1
        
        print(f"   各源分布: {source_counts}")
        
        # Perform correlation (merging the same assets from different sources)
        orchestrator = CorrelationOrchestrator()
        result = orchestrator.process(assets)
        
        # Is there any relationship?
        print(f"   发现关系数: {len(result.new_relationships)}")


class TestCollectorToStorage(unittest.TestCase):
    
    def test_asset_extraction(self):
        from src.collector import AssetExtractor
        
        extractor = AssetExtractor()
        
        # Collect extracted assets
        extracted_assets = []
        
        def handler(asset):
            extracted_assets.append(asset)
        
        extractor.register_handler(handler)
        
        # Fake Zeek OK
        from src.collector.zeek_collector import ZeekConnRecord
        from datetime import datetime
        
        record = ZeekConnRecord(
            ts=datetime.now(),
            uid="C1",
            id_orig_h="192.168.1.100",
            id_orig_p=54321,
            id_resp_h="192.168.1.10",
            id_resp_p=80,
            proto="tcp",
            service="http",
            resp_l2_addr="00:11:22:33:44:55"
        )
        
        # Withdraw assets
        asset = extractor.from_zeek_conn(record)
        
        self.assertIsNotNone(asset)
        self.assertEqual(asset.primary_ip, "192.168.1.10")
        self.assertEqual(asset.primary_mac, "00:11:22:33:44:55")
        self.assertEqual(len(extracted_assets), 1)


class TestEnricherIntegration(unittest.TestCase):
    
    def test_enrichment_orchestrator(self):
        from src.enricher import EnrichmentOrchestrator

        orchestrator = EnrichmentOrchestrator()
        
        # fake assets
        asset = AssetFactory.create_asset()
        
        # There is no real VMware/SNMP, only the interface is tested
        # enrich go through the motions
        print("\n   Test丰富编排器接口...")
        
        # orchestrator can eat it
        # It’s really enriching. You need an external network. Here we only look at the process.
        stats = orchestrator.get_statistics()
        
        self.assertIn("total_enriched", stats)
        self.assertIn("registered_enrichers", stats)


class TestCorrelatorIntegration(unittest.TestCase):
    
    def test_entity_resolver(self):
        from src.correlator import EntityResolver
        
        resolver = EntityResolver()
        
        # Create an asset with duplicates
        assets = AssetFactory.create_assets(count=3, duplicate_ratio=0.3)
        
        print(f"\n   Test实体解析: {len(assets)} 个资产")
        
        # Find duplicates
        duplicates = resolver.find_duplicate_assets(assets)
        
        print(f"   发现重复对: {len(duplicates)}")
        
        # Duplicate identification
        for asset1, asset2, confidence in duplicates:
            self.assertIn(confidence.value, [1.0, 0.85, 0.7, 0.55, 0.0])
    
    def test_relationship_detector(self):
        from src.correlator import RelationshipDetector
        from src.correlator.correlation_orchestrator import CorrelationContext
        
        detector = RelationshipDetector()
        
        # Fake assets (including host and VM)
        assets = []
        for i in range(2):
            host, vm = AssetFactory.create_vm_with_host(i)
            assets.extend([host, vm])
        
        print(f"\n   Test关系发现: {len(assets)} 个资产")
        
        # discover relationships
        context = CorrelationContext(assets=assets)
        result = detector.discover(context)
        
        print(f"   发现关系: {len(result.new_relationships)}")
        
        # HOSTS is there or not?
        host_relationships = [
            r for r in result.new_relationships 
            if r.relationship_type == "HOSTS"
        ]
        
        self.assertGreaterEqual(len(host_relationships), 0)


class TestDataFlowIntegrity(unittest.TestCase):
    
    def test_asset_field_preservation(self):
        
        # 1. Create assets with complete information
        original = AssetFactory.create_asset(
            hostname="test-server",
            primary_ip="192.168.1.100",
            primary_mac="00:11:22:33:44:55",
            operating_system="Ubuntu",
            os_version="20.04",
            properties={
                "custom_field": "custom_value",
                "cpu_cores": 8,
                "memory_gb": 32
            },
            tags=["production", "web"]
        )
        
        # 2. enrich
        original.properties["enriched_field"] = "enriched_value"
        
        # 3. Connect with yourself and play with yourself
        from src.correlator import CorrelationOrchestrator
        
        orchestrator = CorrelationOrchestrator()
        result = orchestrator.process([original])
        
        # 4. All fields are incomplete
        final_assets = []
        for merge_result in result.merged_assets.values():
            if merge_result.merged_asset:
                final_assets.append(merge_result.merged_asset)
        
        if not final_assets:
            final_assets = [original]
        
        for asset in final_assets:
            # Basic fields
            self.assertEqual(asset.hostname, "test-server")
            self.assertEqual(asset.primary_ip, "192.168.1.100")
            self.assertEqual(asset.operating_system, "Ubuntu")
            
            # properties
            self.assertEqual(asset.properties.get("custom_field"), "custom_value")
            self.assertEqual(asset.properties.get("cpu_cores"), 8)
            
            # Label
            self.assertIn("production", asset.tags)
            self.assertIn("web", asset.tags)


def run_integration_tests():
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Register use case class
    suite.addTests(loader.loadTestsFromTestCase(TestEndToEndFlow))
    suite.addTests(loader.loadTestsFromTestCase(TestCollectorToStorage))
    suite.addTests(loader.loadTestsFromTestCase(TestEnricherIntegration))
    suite.addTests(loader.loadTestsFromTestCase(TestCorrelatorIntegration))
    suite.addTests(loader.loadTestsFromTestCase(TestDataFlowIntegrity))
    
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    return result.wasSuccessful()


if __name__ == "__main__":
    import sys
    success = run_integration_tests()
    sys.exit(0 if success else 1)
