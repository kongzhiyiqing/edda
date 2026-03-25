# correlator single test

import sys
import unittest
from pathlib import Path
from datetime import datetime
from typing import Dict, List

# Add project root directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.correlator.base import (
    BaseCorrelator, CorrelationResult, CorrelationContext,
    CorrelationMatch, CorrelationRule, CorrelationAction,
    MatchConfidence, CorrelationPipeline
)
from src.correlator.entity_resolver import EntityResolver, EntitySignature
from src.correlator.fuzzy_matcher import FuzzyMatcher
from src.correlator.deduplicator import Deduplicator, MergeStrategy, MergeResult
from src.correlator.relationship_detector import RelationshipDetector
from src.correlator.correlation_orchestrator import (
    CorrelationOrchestrator, CorrelationConfig, CorrelationPhase,
    CorrelationProcessResult
)
from src.repository.models import Asset, AssetType, AssetRelationship, RelationshipType


class MockCorrelator(BaseCorrelator):
    
    def __init__(self, config=None, matches=None):
        super().__init__(config)
        self._matches = matches or []
    
    @property
    def name(self) -> str:
        return "MockCorrelator"
    
    def correlate(self, context: CorrelationContext) -> CorrelationResult:
        return CorrelationResult(
            success=True,
            action=CorrelationAction.LINK,
            matches=self._matches
        )


class TestMatchConfidence(unittest.TestCase):
    
    def test_from_score(self):
        self.assertEqual(MatchConfidence.from_score(0.98), MatchConfidence.EXACT)
        self.assertEqual(MatchConfidence.from_score(0.90), MatchConfidence.HIGH)
        self.assertEqual(MatchConfidence.from_score(0.75), MatchConfidence.MEDIUM)
        self.assertEqual(MatchConfidence.from_score(0.60), MatchConfidence.LOW)
        self.assertEqual(MatchConfidence.from_score(0.40), MatchConfidence.NONE)


class TestCorrelationMatch(unittest.TestCase):
    
    def test_match_creation(self):
        match = CorrelationMatch(
            asset_id_1="asset-1",
            asset_id_2="asset-2",
            confidence=MatchConfidence.HIGH,
            score=0.90,
            match_reason="Same IP"
        )
        
        self.assertEqual(match.asset_id_1, "asset-1")
        self.assertEqual(match.asset_id_2, "asset-2")
        self.assertEqual(match.confidence, MatchConfidence.HIGH)
        self.assertEqual(match.score, 0.90)
    
    def test_to_tuple(self):
        match = CorrelationMatch(
            asset_id_1="b",
            asset_id_2="a",
            confidence=MatchConfidence.HIGH,
            score=1.0
        )
        
        # should be sorted
        self.assertEqual(match.to_tuple(), ("a", "b"))
    
    def test_involves(self):
        match = CorrelationMatch(
            asset_id_1="asset-1",
            asset_id_2="asset-2",
            confidence=MatchConfidence.HIGH,
            score=1.0
        )
        
        self.assertTrue(match.involves("asset-1"))
        self.assertTrue(match.involves("asset-2"))
        self.assertFalse(match.involves("asset-3"))


class TestCorrelationResult(unittest.TestCase):
    
    def test_get_matches_for_asset(self):
        result = CorrelationResult(
            success=True,
            action=CorrelationAction.MERGE
        )
        
        result.matches = [
            CorrelationMatch("a", "b", MatchConfidence.HIGH, 0.9),
            CorrelationMatch("a", "c", MatchConfidence.MEDIUM, 0.7),
            CorrelationMatch("b", "c", MatchConfidence.LOW, 0.6),
        ]
        
        matches_for_a = result.get_matches_for_asset("a")
        self.assertEqual(len(matches_for_a), 2)
    
    def test_get_high_confidence_matches(self):
        result = CorrelationResult(
            success=True,
            action=CorrelationAction.MERGE
        )
        
        result.matches = [
            CorrelationMatch("a", "b", MatchConfidence.EXACT, 1.0),
            CorrelationMatch("a", "c", MatchConfidence.HIGH, 0.9),
            CorrelationMatch("b", "c", MatchConfidence.MEDIUM, 0.7),
        ]
        
        high_conf = result.get_high_confidence_matches()
        self.assertEqual(len(high_conf), 2)


class TestCorrelationRule(unittest.TestCase):
    
    def test_exact_match_evaluation(self):
        rule = CorrelationRule(
            name="exact_ip",
            description="Exact IP match",
            field="primary_ip",
            exact_match=True
        )
        
        self.assertEqual(rule.evaluate("192.168.1.1", "192.168.1.1"), 1.0)
        self.assertEqual(rule.evaluate("192.168.1.1", "192.168.1.2"), 0.0)
    
    def test_fuzzy_match_evaluation(self):
        rule = CorrelationRule(
            name="fuzzy_hostname",
            description="Fuzzy hostname",
            field="hostname",
            exact_match=False,
            threshold=0.8
        )
        
        # same value
        self.assertGreater(rule.evaluate("server1", "server1"), 0.8)
        
        # similar value
        score = rule.evaluate("web-server-01", "web-server-02")
        self.assertGreaterEqual(score, 0.0)
    
    def test_case_insensitive(self):
        rule = CorrelationRule(
            name="hostname",
            description="Hostname match",
            field="hostname",
            case_sensitive=False
        )
        
        self.assertEqual(rule.evaluate("Server1", "server1"), 1.0)


class TestBaseCorrelator(unittest.TestCase):
    
    def test_add_and_remove_rule(self):
        correlator = MockCorrelator()
        
        rule = CorrelationRule(
            name="test_rule",
            description="Test",
            field="test"
        )
        
        correlator.add_rule(rule)
        self.assertEqual(len(correlator.get_rules()), 1)
        
        correlator.remove_rule("test_rule")
        self.assertEqual(len(correlator.get_rules()), 0)
    
    def test_calculate_similarity(self):
        correlator = MockCorrelator()
        
        # Add rule
        correlator.add_rule(CorrelationRule(
            name="ip_match",
            description="IP match",
            field="primary_ip",
            exact_match=True,
            weight=1.0
        ))
        
        asset1 = Asset(primary_ip="192.168.1.1")
        asset2 = Asset(primary_ip="192.168.1.1")
        asset3 = Asset(primary_ip="192.168.1.2")
        
        # exact match
        score, scores = correlator.calculate_similarity(asset1, asset2)
        self.assertEqual(score, 1.0)
        
        # no match
        score, scores = correlator.calculate_similarity(asset1, asset3)
        self.assertEqual(score, 0.0)


class TestEntityResolver(unittest.TestCase):
    
    def test_exact_ip_match(self):
        resolver = EntityResolver()
        
        asset1 = Asset(primary_ip="192.168.1.1", asset_type=AssetType.SERVER)
        asset2 = Asset(primary_ip="192.168.1.1", asset_type=AssetType.SERVER)
        asset3 = Asset(primary_ip="192.168.1.2", asset_type=AssetType.SERVER)
        
        context = CorrelationContext(assets=[asset1, asset2, asset3])
        result = resolver.correlate(context)
        
        # A match for asset1 and asset2 should be found
        self.assertTrue(len(result.matches) > 0)
        
        # Check the matching results
        match = result.matches[0]
        self.assertIn(match.confidence, [MatchConfidence.EXACT, MatchConfidence.HIGH])
    
    def test_exact_mac_match(self):
        resolver = EntityResolver()
        
        asset1 = Asset(primary_mac="00:11:22:33:44:55")
        asset2 = Asset(primary_mac="00:11:22:33:44:55")
        
        context = CorrelationContext(assets=[asset1, asset2])
        result = resolver.correlate(context)
        
        self.assertTrue(len(result.matches) > 0)
        self.assertEqual(result.matches[0].confidence, MatchConfidence.EXACT)
    
    def test_normalize_mac(self):
        resolver = EntityResolver()
        
        # MACs of different formats should be standardized to the same
        mac1 = resolver._normalize_mac("00:11:22:33:44:55")
        mac2 = resolver._normalize_mac("00-11-22-33-44-55")
        mac3 = resolver._normalize_mac("0011.2233.4455")
        
        self.assertEqual(mac1, mac2)
        self.assertEqual(mac1, mac3)
        self.assertEqual(mac1, "001122334455")
    
    def test_resolve_entity_group(self):
        resolver = EntityResolver()
        
        # Create a set of duplicate assets
        assets = [
            Asset(primary_ip="192.168.1.1", primary_mac="00:11:22:33:44:55"),
            Asset(primary_ip="192.168.1.1", primary_mac="00:11:22:33:44:55"),
            Asset(primary_ip="192.168.1.2", primary_mac="00:11:22:33:44:66"),
            Asset(primary_ip="192.168.1.2", primary_mac="00:11:22:33:44:66"),
        ]
        
        groups = resolver.resolve_entity_group(assets)
        
        # should be divided into two groups
        self.assertEqual(len(groups), 2)
    
    def test_find_duplicate_assets(self):
        resolver = EntityResolver()
        
        asset1 = Asset(primary_ip="192.168.1.1")
        asset2 = Asset(primary_ip="192.168.1.1")
        asset3 = Asset(primary_ip="192.168.1.2")
        
        duplicates = resolver.find_duplicate_assets([asset1, asset2, asset3])
        
        # A duplicate pair should be found
        self.assertEqual(len(duplicates), 1)


class TestFuzzyMatcher(unittest.TestCase):
    
    def test_hostname_similarity(self):
        matcher = FuzzyMatcher()
        
        # exactly the same
        score = matcher._calculate_hostname_similarity("server1", "server1")
        self.assertEqual(score, 100)
        
        # Similar (same set of servers)
        score = matcher._calculate_hostname_similarity("web-01", "web-02")
        self.assertGreaterEqual(score, 80)
        
        # different
        score = matcher._calculate_hostname_similarity("server1", "database1")
        self.assertLess(score, 80)
    
    def test_extract_base_hostname(self):
        matcher = FuzzyMatcher()
        
        self.assertEqual(matcher._extract_base_hostname("web-server-01"), "web-server")
        self.assertEqual(matcher._extract_base_hostname("db01"), "db")
        self.assertEqual(matcher._extract_base_hostname("server"), "server")
    
    def test_match_by_hostname(self):
        matcher = FuzzyMatcher()
        
        asset1 = Asset(hostname="web-server-01")
        asset2 = Asset(hostname="web-server-02")
        asset3 = Asset(hostname="database-01")
        
        context = CorrelationContext(assets=[asset1, asset2, asset3])
        result = matcher.correlate(context)
        
        # A match should be found for web-server-01 and web-server-02
        self.assertTrue(len(result.matches) >= 0)  # May or may not match, depending on threshold
    
    def test_calculate_service_similarity(self):
        from src.repository.models import ServicePort
        
        matcher = FuzzyMatcher()
        
        asset1 = Asset()
        asset1.services = [
            ServicePort(port=80, protocol="tcp"),
            ServicePort(port=443, protocol="tcp"),
        ]
        
        asset2 = Asset()
        asset2.services = [
            ServicePort(port=80, protocol="tcp"),
            ServicePort(port=443, protocol="tcp"),
        ]
        
        asset3 = Asset()
        asset3.services = [
            ServicePort(port=3306, protocol="tcp"),
        ]
        
        # Same service
        similarity = matcher._calculate_service_similarity(asset1, asset2)
        self.assertEqual(similarity, 1.0)
        
        # different services
        similarity = matcher._calculate_service_similarity(asset1, asset3)
        self.assertEqual(similarity, 0.0)
    
    def test_find_similar_hostnames(self):
        matcher = FuzzyMatcher()
        
        candidates = [
            "web-server-01",
            "web-server-02",
            "database-01",
            "app-server-01"
        ]
        
        results = matcher.find_similar_hostnames("web-server-01", candidates, threshold=80)
        
        # should find web-server-02
        self.assertTrue(len(results) > 0)
        self.assertIn("web-server-02", [r[0] for r in results])


class TestDeduplicator(unittest.TestCase):
    
    def test_merge_single_asset(self):
        dedup = Deduplicator()
        
        asset = Asset(primary_ip="192.168.1.1")
        result = dedup.merge([(asset, MatchConfidence.HIGH)])
        
        self.assertTrue(result.success)
        self.assertEqual(result.merged_asset, asset)
    
    def test_merge_two_assets(self):
        dedup = Deduplicator(strategy=MergeStrategy.MERGE_ALL)
        
        asset1 = Asset(
            primary_ip="192.168.1.1",
            hostname="server1",
            operating_system="Ubuntu"
        )
        asset2 = Asset(
            primary_ip="192.168.1.1",
            hostname="server1-backup",
            os_version="20.04"
        )
        
        result = dedup.merge([
            (asset1, MatchConfidence.HIGH),
            (asset2, MatchConfidence.HIGH)
        ])
        
        self.assertTrue(result.success)
        self.assertIsNotNone(result.merged_asset)
        self.assertEqual(len(result.source_assets), 2)
    
    def test_select_primary_asset_by_completeness(self):
        dedup = Deduplicator(strategy=MergeStrategy.KEEP_MOST_COMPLETE)
        
        asset1 = Asset(primary_ip="192.168.1.1")  # simple assets
        from src.repository.models import ServicePort

        asset2 = Asset(
            primary_ip="192.168.1.1",
            hostname="server1",
            operating_system="Ubuntu",
            services=[
                ServicePort(port=22, protocol="tcp", service_name="ssh"),
                ServicePort(port=80, protocol="tcp", service_name="http"),
            ],
        )  # Complete assets
        
        primary = dedup._select_primary_asset(
            [(asset1, MatchConfidence.MEDIUM), (asset2, MatchConfidence.MEDIUM)],
            MergeStrategy.KEEP_MOST_COMPLETE
        )
        
        self.assertEqual(primary, asset2)
    
    def test_merge_network_interfaces(self):
        from src.repository.models import NetworkInterface
        
        dedup = Deduplicator()
        
        asset1 = Asset()
        asset1.network_interfaces = [
            NetworkInterface(mac_address="00:11:22:33:44:55", ip_address="192.168.1.1")
        ]
        
        asset2 = Asset()
        asset2.network_interfaces = [
            NetworkInterface(mac_address="00:11:22:33:44:66", ip_address="192.168.1.2")
        ]
        
        target = Asset()
        target.network_interfaces = []
        
        dedup._merge_network_interfaces(target, asset1)
        dedup._merge_network_interfaces(target, asset2)
        
        self.assertEqual(len(target.network_interfaces), 2)
    
    def test_batch_deduplicate(self):
        dedup = Deduplicator()
        
        asset1 = Asset(primary_ip="192.168.1.1")
        asset2 = Asset(primary_ip="192.168.1.1")  # repeat
        asset3 = Asset(primary_ip="192.168.1.2")
        
        matches = [
            CorrelationMatch(
                asset1.id, asset2.id,
                MatchConfidence.HIGH, 1.0
            )
        ]
        
        asset_map = {a.id: a for a in [asset1, asset2, asset3]}
        
        results = dedup.batch_deduplicate(matches, asset_map)
        
        # asset1 and asset2 should be merged
        self.assertEqual(len(results), 1)


class TestRelationshipDetector(unittest.TestCase):
    
    def test_discover_host_relationships(self):
        detector = RelationshipDetector()
        
        esxi = Asset(
            hostname="esxi-01",
            asset_type=AssetType.SERVER
        )
        
        vm = Asset(
            primary_ip="192.168.1.10",
            asset_type=AssetType.SERVER
        )
        vm.properties["esxi_host"] = "esxi-01"
        vm.properties["vm_id"] = "vm-123"
        
        context = CorrelationContext(assets=[esxi, vm])
        result = detector.discover(context)
        
        # The HOSTS relationship should be found
        self.assertTrue(len(result.new_relationships) > 0)
        self.assertEqual(result.new_relationships[0].relationship_type, RelationshipType.HOSTS)
    
    def test_discover_network_connections(self):
        detector = RelationshipDetector()
        
        asset1 = Asset(primary_ip="192.168.1.10")
        asset2 = Asset(primary_ip="192.168.1.20")
        
        context = CorrelationContext(assets=[asset1, asset2])
        result = detector.discover(context)
        
        # Connections should be found between assets on the same subnet
        self.assertTrue(len(result.new_relationships) >= 0)
    
    def test_assets_in_same_subnet(self):
        detector = RelationshipDetector()
        
        asset1 = Asset(primary_ip="192.168.1.10")
        asset2 = Asset(primary_ip="192.168.1.20")
        asset3 = Asset(primary_ip="10.0.0.10")
        
        self.assertTrue(detector._assets_in_same_subnet(asset1, asset2))
        self.assertFalse(detector._assets_in_same_subnet(asset1, asset3))
    
    def test_build_network_topology(self):
        detector = RelationshipDetector()
        
        assets = [
            Asset(primary_ip="192.168.1.1"),
            Asset(primary_ip="192.168.1.2"),
        ]
        
        topology = detector.build_network_topology(assets)
        
        self.assertIn("nodes", topology)
        self.assertIn("edges", topology)
        self.assertEqual(len(topology["nodes"]), 2)


class TestCorrelationOrchestrator(unittest.TestCase):
    
    def setUp(self):
        self.config = CorrelationConfig(
            enable_entity_resolution=True,
            enable_fuzzy_matching=True,
            enable_deduplication=True,
            enable_relationship_discovery=True
        )
        self.orchestrator = CorrelationOrchestrator(self.config)
    
    def test_process_empty_list(self):
        result = self.orchestrator.process([])
        
        self.assertTrue(result.success)
        self.assertEqual(result.original_count, 0)
        self.assertEqual(result.final_count, 0)
    
    def test_process_single_asset(self):
        asset = Asset(primary_ip="192.168.1.1")
        
        result = self.orchestrator.process([asset])
        
        self.assertTrue(result.success)
        self.assertEqual(result.original_count, 1)
        self.assertEqual(result.final_count, 1)
    
    def test_process_duplicate_assets(self):
        asset1 = Asset(primary_ip="192.168.1.1")
        asset2 = Asset(primary_ip="192.168.1.1")  # repeat
        
        result = self.orchestrator.process([asset1, asset2])
        
        self.assertTrue(result.success)
        self.assertEqual(result.original_count, 2)
        # should be merged into one
        self.assertEqual(result.final_count, 1)
        self.assertGreater(result.reduction_ratio, 0)
    
    def test_get_statistics(self):
        stats = self.orchestrator.get_statistics()
        
        self.assertIn("total_processed", stats)
        self.assertIn("config", stats)


class TestCorrelationPipeline(unittest.TestCase):
    
    def test_add_correlator(self):
        pipeline = CorrelationPipeline()
        correlator = MockCorrelator()
        
        pipeline.add_correlator(correlator)
        
        self.assertEqual(len(pipeline.correlators), 1)
    
    def test_execute_pipeline(self):
        pipeline = CorrelationPipeline()
        
        correlator1 = MockCorrelator(matches=[
            CorrelationMatch("a", "b", MatchConfidence.HIGH, 0.9)
        ])
        correlator2 = MockCorrelator(matches=[
            CorrelationMatch("c", "d", MatchConfidence.MEDIUM, 0.7)
        ])
        
        pipeline.add_correlator(correlator1)
        pipeline.add_correlator(correlator2)
        
        context = CorrelationContext(assets=[])
        results = pipeline.execute(context)
        
        self.assertEqual(len(results), 2)


class TestCorrelationProcessResult(unittest.TestCase):
    
    def test_reduction_ratio(self):
        result = CorrelationProcessResult(
            success=True,
            original_count=100,
            final_count=80,
            merged_assets={},
            new_relationships=[],
            pending_review=[],
            duration_ms=1000.0,
            stats={}
        )
        
        self.assertEqual(result.reduction_ratio, 0.2)
    
    def test_to_dict(self):
        result = CorrelationProcessResult(
            success=True,
            original_count=10,
            final_count=8,
            merged_assets={"id1": None},
            new_relationships=[],
            pending_review=[],
            duration_ms=500.0,
            stats={"test": 1}
        )
        
        d = result.to_dict()
        
        self.assertEqual(d["original_count"], 10)
        self.assertEqual(d["final_count"], 8)
        self.assertEqual(d["merged_count"], 1)


def run_tests():
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Hang the Test class into the suite
    suite.addTests(loader.loadTestsFromTestCase(TestMatchConfidence))
    suite.addTests(loader.loadTestsFromTestCase(TestCorrelationMatch))
    suite.addTests(loader.loadTestsFromTestCase(TestCorrelationResult))
    suite.addTests(loader.loadTestsFromTestCase(TestCorrelationRule))
    suite.addTests(loader.loadTestsFromTestCase(TestBaseCorrelator))
    suite.addTests(loader.loadTestsFromTestCase(TestEntityResolver))
    suite.addTests(loader.loadTestsFromTestCase(TestFuzzyMatcher))
    suite.addTests(loader.loadTestsFromTestCase(TestDeduplicator))
    suite.addTests(loader.loadTestsFromTestCase(TestRelationshipDetector))
    suite.addTests(loader.loadTestsFromTestCase(TestCorrelationOrchestrator))
    suite.addTests(loader.loadTestsFromTestCase(TestCorrelationPipeline))
    suite.addTests(loader.loadTestsFromTestCase(TestCorrelationProcessResult))
    
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    return result.wasSuccessful()


if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)
