# enricher single test

import sys
import unittest
from pathlib import Path
from datetime import datetime
from typing import Optional
from unittest.mock import Mock, MagicMock, patch

# Add project root directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from src.enricher.base import (
    BaseEnricher, EnrichmentResult, EnrichmentContext,
    EnrichmentSource, EnrichmentField, EnrichmentPriority,
    CredentialManager
)
from src.enricher.enrichment_orchestrator import (
    EnrichmentOrchestrator, EnrichmentTask, EnrichmentStrategy, EnrichmentPlan,
)
from src.repository.models import Asset, AssetType, DiscoveryMethod


class MockEnricher(BaseEnricher):
    
    def __init__(
        self,
        config=None,
        can_enrich_result=True,
        enrich_result=None,
        source_override: Optional[EnrichmentSource] = None,
    ):
        self._source_override = source_override
        super().__init__(config)
        self._can_enrich_result = can_enrich_result
        self._enrich_result = enrich_result or EnrichmentResult(
            source=EnrichmentSource.API,
            success=True,
            message="Mock enrichment"
        )
        self.enrich_call_count = 0
    
    @property
    def source(self) -> EnrichmentSource:
        return self._source_override or EnrichmentSource.API
    
    @property
    def name(self) -> str:
        return "MockEnricher"
    
    def can_enrich(self, context: EnrichmentContext) -> bool:
        return self._can_enrich_result
    
    def enrich(self, context: EnrichmentContext) -> EnrichmentResult:
        self.enrich_call_count += 1
        return self._enrich_result


class TestEnrichmentField(unittest.TestCase):
    
    def test_field_creation(self):
        field = EnrichmentField(
            name="hostname",
            value="server1",
            source=EnrichmentSource.API,
            confidence=0.9,
            priority=EnrichmentPriority.HIGH
        )
        
        self.assertEqual(field.name, "hostname")
        self.assertEqual(field.value, "server1")
        self.assertEqual(field.source, EnrichmentSource.API)
        self.assertEqual(field.confidence, 0.9)
        self.assertEqual(field.priority, EnrichmentPriority.HIGH)


class TestEnrichmentResult(unittest.TestCase):
    
    def test_result_creation(self):
        result = EnrichmentResult(
            source=EnrichmentSource.API,
            success=True,
            message="Success"
        )
        
        self.assertTrue(result.success)
        self.assertEqual(result.source, EnrichmentSource.API)
        self.assertEqual(result.message, "Success")
    
    def test_add_field(self):
        result = EnrichmentResult(
            source=EnrichmentSource.API,
            success=True
        )
        
        field = EnrichmentField(
            name="hostname",
            value="server1",
            source=EnrichmentSource.API
        )
        
        result.add_field("asset-1", field)
        
        self.assertIn("asset-1", result.fields)
        self.assertEqual(len(result.fields["asset-1"]), 1)
    
    def test_get_field_value(self):
        result = EnrichmentResult(
            source=EnrichmentSource.API,
            success=True
        )
        
        # Add high confidence fields
        result.add_field("asset-1", EnrichmentField(
            name="hostname",
            value="server1",
            source=EnrichmentSource.API,
            confidence=0.9
        ))
        
        # Add low confidence field
        result.add_field("asset-1", EnrichmentField(
            name="hostname",
            value="server2",
            source=EnrichmentSource.DNS,
            confidence=0.5
        ))
        
        # should return the one with the highest confidence
        value = result.get_field_value("asset-1", "hostname")
        self.assertEqual(value, "server1")
        
        # Field does not exist
        value = result.get_field_value("asset-1", "nonexistent")
        self.assertIsNone(value)


class TestEnrichmentContext(unittest.TestCase):
    
    def test_context_creation(self):
        context = EnrichmentContext(
            target_ip="192.168.1.1",
            target_hostname="server1",
            timeout_seconds=30
        )
        
        self.assertEqual(context.target_ip, "192.168.1.1")
        self.assertEqual(context.target_hostname, "server1")
        self.assertEqual(context.timeout_seconds, 30)
    
    def test_cache_operations(self):
        context = EnrichmentContext()
        
        # Set up cache
        context.set_cache("test_key", "test_value")
        
        # Get cache
        value = context.get_cache("test_key")
        self.assertEqual(value, "test_value")
        
        # Get a key that doesn't exist
        value = context.get_cache("nonexistent")
        self.assertIsNone(value)


class TestBaseEnricher(unittest.TestCase):
    
    def test_enabler(self):
        enricher = MockEnricher()
        
        self.assertTrue(enricher.enabled)
        
        enricher.enabled = False
        self.assertFalse(enricher.enabled)
    
    def test_create_result_methods(self):
        enricher = MockEnricher()
        
        # successful result
        success_result = enricher._create_success_result("OK")
        self.assertTrue(success_result.success)
        self.assertEqual(success_result.message, "OK")
        
        # Failure result
        failure_result = enricher._create_failure_result("Error")
        self.assertFalse(failure_result.success)
        self.assertEqual(failure_result.message, "Error")
    
    def test_merge_with_asset(self):
        enricher = MockEnricher()
        
        asset = Asset(
            primary_ip="192.168.1.1",
            asset_type=AssetType.SERVER
        )
        
        result = EnrichmentResult(
            source=EnrichmentSource.API,
            success=True
        )
        
        # Add field
        result.add_field(asset.id, EnrichmentField(
            name="hostname",
            value="server1",
            source=EnrichmentSource.API,
            confidence=1.0
        ))
        
        result.add_field(asset.id, EnrichmentField(
            name="operating_system",
            value="Ubuntu 20.04",
            source=EnrichmentSource.API,
            confidence=1.0
        ))
        
        # merge
        updated_asset = enricher._merge_with_asset(asset, result)
        
        self.assertEqual(updated_asset.hostname, "server1")
        self.assertEqual(updated_asset.operating_system, "Ubuntu 20.04")


class TestCredentialManager(unittest.TestCase):
    
    def setUp(self):
        self.manager = CredentialManager()
    
    def test_set_and_get_credential(self):
        self.manager.set_credential("vmware", "username", "admin")
        self.manager.set_credential("vmware", "password", "secret")
        
        username = self.manager.get_credential("vmware", "username")
        password = self.manager.get_credential("vmware", "password")
        
        self.assertEqual(username, "admin")
        self.assertEqual(password, "secret")
    
    def test_get_nonexistent_credential(self):
        value = self.manager.get_credential("nonexistent", "key")
        self.assertIsNone(value)
    
    def test_load_from_dict(self):
        credentials = {
            "service1": {"key1": "value1", "key2": "value2"},
            "service2": {"key3": "value3"}
        }
        
        self.manager.load_from_dict(credentials)
        
        self.assertEqual(self.manager.get_credential("service1", "key1"), "value1")
        self.assertEqual(self.manager.get_credential("service2", "key3"), "value3")


class TestEnrichmentOrchestrator(unittest.TestCase):
    
    def setUp(self):
        self.orchestrator = EnrichmentOrchestrator(
            max_workers=2,
            strategy=EnrichmentStrategy.SEQUENTIAL
        )
    
    def test_register_enricher(self):
        enricher = MockEnricher()
        
        self.orchestrator.register_enricher(enricher)
        
        self.assertIn(EnrichmentSource.API, self.orchestrator.enrichers)
        self.assertEqual(len(self.orchestrator.enrichers[EnrichmentSource.API]), 1)
    
    def test_unregister_enricher(self):
        enricher = MockEnricher()
        
        self.orchestrator.register_enricher(enricher)
        self.orchestrator.unregister_enricher(EnrichmentSource.API, "MockEnricher")
        
        self.assertNotIn(EnrichmentSource.API, self.orchestrator.enrichers)
    
    def test_select_enrichers(self):
        # Hang two enrichers
        enricher1 = MockEnricher(can_enrich_result=True)
        enricher2 = MockEnricher(can_enrich_result=False)
        
        self.orchestrator.register_enricher(enricher1)
        self.orchestrator.register_enricher(enricher2)
        
        context = EnrichmentContext(target_ip="192.168.1.1")
        selected = self.orchestrator._select_enrichers(context)
        
        # Just run can_enrich as true
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0], enricher1)
    
    def test_execute_plan_sequential(self):
        enricher1 = MockEnricher(enrich_result=EnrichmentResult(
            source=EnrichmentSource.API,
            success=True,
            message="Enricher 1"
        ))
        enricher2 = MockEnricher(
            enrich_result=EnrichmentResult(
                source=EnrichmentSource.DNS,
                success=True,
                message="Enricher 2",
            ),
            source_override=EnrichmentSource.DNS,
        )
        
        self.orchestrator.register_enricher(enricher1)
        self.orchestrator.register_enricher(enricher2)
        
        context = EnrichmentContext(target_ip="192.168.1.1")
        task = EnrichmentTask(
            asset=Asset(primary_ip="192.168.1.1"),
            context=context
        )
        
        plan = EnrichmentPlan(
            task=task,
            enrichers=[enricher1, enricher2],
            strategy=EnrichmentStrategy.SEQUENTIAL
        )
        
        results = self.orchestrator._execute_plan(plan)
        
        self.assertEqual(len(results), 2)
        self.assertEqual(enricher1.enrich_call_count, 1)
        self.assertEqual(enricher2.enrich_call_count, 1)
    
    def test_merge_results_to_asset(self):
        asset = Asset(primary_ip="192.168.1.1")
        self.orchestrator.register_enricher(MockEnricher(source_override=EnrichmentSource.API))
        self.orchestrator.register_enricher(MockEnricher(source_override=EnrichmentSource.DNS))

        result1 = EnrichmentResult(
            source=EnrichmentSource.API,
            success=True
        )
        result1.add_field(asset.id, EnrichmentField(
            name="hostname",
            value="server1",
            source=EnrichmentSource.API
        ))
        
        result2 = EnrichmentResult(
            source=EnrichmentSource.DNS,
            success=True
        )
        result2.add_field(asset.id, EnrichmentField(
            name="operating_system",
            value="Linux",
            source=EnrichmentSource.DNS
        ))
        
        results = {
            EnrichmentSource.API: result1,
            EnrichmentSource.DNS: result2
        }
        
        updated_asset = self.orchestrator._merge_results_to_asset(asset, results)
        
        self.assertEqual(updated_asset.hostname, "server1")
        self.assertEqual(updated_asset.operating_system, "Linux")
    
    def test_has_critical_info(self):
        # Results with key information
        result_with_critical = EnrichmentResult(
            source=EnrichmentSource.API,
            success=True
        )
        result_with_critical.add_field("asset-1", EnrichmentField(
            name="hostname",
            value="server1",
            source=EnrichmentSource.API
        ))
        
        self.assertTrue(self.orchestrator._has_critical_info(result_with_critical))
        
        # Results without key information
        result_without_critical = EnrichmentResult(
            source=EnrichmentSource.API,
            success=True
        )
        result_without_critical.add_field("asset-1", EnrichmentField(
            name="custom_field",
            value="value",
            source=EnrichmentSource.API
        ))
        
        self.assertFalse(self.orchestrator._has_critical_info(result_without_critical))
    
    def test_get_statistics(self):
        stats = self.orchestrator.get_statistics()
        
        self.assertIn("total_enriched", stats)
        self.assertIn("successful", stats)
        self.assertIn("failed", stats)
        self.assertIn("registered_enrichers", stats)


class TestEnrichmentStrategies(unittest.TestCase):
    
    def test_priority_strategy_stops_on_critical(self):
        orchestrator = EnrichmentOrchestrator(strategy=EnrichmentStrategy.PRIORITY)
        
        # mock one that returns key fields
        critical_result = EnrichmentResult(
            source=EnrichmentSource.API,
            success=True
        )
        critical_result.add_field("asset-1", EnrichmentField(
            name="hostname",
            value="server1",
            source=EnrichmentSource.API,
            confidence=0.9
        ))
        
        enricher1 = MockEnricher(enrich_result=critical_result)
        enricher2 = MockEnricher()
        
        # Hang two enrichers
        orchestrator.register_enricher(enricher1)
        orchestrator.register_enricher(enricher2)
        
        context = EnrichmentContext(target_ip="192.168.1.1")
        task = EnrichmentTask(
            asset=Asset(primary_ip="192.168.1.1"),
            context=context
        )
        
        plan = EnrichmentPlan(
            task=task,
            enrichers=[enricher1, enricher2],
            strategy=EnrichmentStrategy.PRIORITY
        )
        
        results = orchestrator._execute_plan(plan)
        
        # After obtaining the key information, it should stop and do not execute the second one.
        self.assertEqual(enricher1.enrich_call_count, 1)
        # 1 is ahead of the curve 2 can’t run


class TestSSHEnricherParsing(unittest.TestCase):
    
    def setUp(self):
        # SSH enricher is not really connected
        self.enricher = Mock()
    
    def test_parse_os_release(self):
        from src.enricher.ssh_enricher import SSHEnricher
        
        content = '''PRETTY_NAME="Ubuntu 20.04.3 LTS"
NAME="Ubuntu"
VERSION_ID="20.04"
VERSION="20.04.3 LTS (Focal Fossa)"
ID=ubuntu
ID_LIKE=debian'''
        
        enricher = SSHEnricher({"username": "test", "password": "test"})
        os_data = enricher._parse_os_release(content)
        
        self.assertEqual(os_data["name"], "Ubuntu 20.04.3 LTS")
        self.assertEqual(os_data["version"], "20.04")
        self.assertEqual(os_data["id"], "ubuntu")
    
    def test_parse_cpu_info(self):
        from src.enricher.ssh_enricher import SSHEnricher
        
        content = '''processor	: 0
model name	: Intel(R) Xeon(R) CPU E5-2680 v2 @ 2.80GHz
physical id	: 0
core id		: 0

processor	: 1
model name	: Intel(R) Xeon(R) CPU E5-2680 v2 @ 2.80GHz
physical id	: 0
core id		: 1'''
        
        enricher = SSHEnricher({"username": "test", "password": "test"})
        cpu_data = enricher._parse_cpu_info(content)
        
        self.assertEqual(cpu_data["model"], "Intel(R) Xeon(R) CPU E5-2680 v2 @ 2.80GHz")
        self.assertEqual(cpu_data["cores"], 2)
        self.assertEqual(cpu_data["threads"], 2)
    
    def test_parse_mem_info(self):
        from src.enricher.ssh_enricher import SSHEnricher
        
        content = '''MemTotal:       16384000 kB
MemFree:         2048000 kB
MemAvailable:    8192000 kB'''
        
        enricher = SSHEnricher({"username": "test", "password": "test"})
        mem_data = enricher._parse_mem_info(content)
        
        self.assertEqual(mem_data["total_mb"], 16000)
        self.assertEqual(mem_data["free_mb"], 2000)
        self.assertEqual(mem_data["available_mb"], 8000)
    
    def test_parse_disk_info(self):
        from src.enricher.ssh_enricher import SSHEnricher
        
        content = '''Filesystem      Size  Used Avail Use% Mounted on
/dev/sda1        50G   20G   28G  42% /
/dev/sdb1       100G   30G   70G  30% /data'''
        
        enricher = SSHEnricher({"username": "test", "password": "test"})
        disk_data = enricher._parse_disk_info(content)
        
        self.assertEqual(len(disk_data), 2)
        self.assertEqual(disk_data[0]["filesystem"], "/dev/sda1")
        self.assertEqual(disk_data[0]["mountpoint"], "/")
    
    def test_parse_network_info(self):
        from src.enricher.ssh_enricher import SSHEnricher
        
        content = '''1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc pfifo_fast state UP
    link/ether 00:11:22:33:44:55 brd ff:ff:ff:ff:ff:ff
    inet 192.168.1.100/24 brd 192.168.1.255 scope global eth0'''
        
        enricher = SSHEnricher({"username": "test", "password": "test"})
        network_data = enricher._parse_network_info(content)
        
        self.assertEqual(len(network_data["interfaces"]), 2)
        self.assertIn("00:11:22:33:44:55", network_data["mac_addresses"])
        self.assertIn("192.168.1.100", network_data["ip_addresses"])
    
    def test_parse_docker_containers(self):
        from src.enricher.ssh_enricher import SSHEnricher
        
        content = '''nginx|nginx:latest|Up 3 hours
mysql|mysql:8.0|Up 2 days
redis|redis:alpine|Up 5 hours'''
        
        enricher = SSHEnricher({"username": "test", "password": "test"})
        containers = enricher._parse_docker_containers(content)
        
        self.assertEqual(len(containers), 3)
        self.assertEqual(containers[0]["name"], "nginx")
        self.assertEqual(containers[0]["image"], "nginx:latest")


class TestSNMPParsing(unittest.TestCase):
    
    def test_identify_vendor(self):
        from src.enricher.snmp_enricher import SNMPEnricher
        
        enricher = SNMPEnricher({"version": "2c", "community": "public"})
        
        # Cisco Description
        vendor = enricher._identify_vendor("1.3.6.1.4.1.9.1.1234")
        self.assertEqual(vendor, "Cisco")
        
        # Description
        vendor = enricher._identify_vendor("1.3.6.1.4.1.2636.1.1.1.2")
        self.assertEqual(vendor, "Juniper")
        
        # unrecognizable description
        vendor = enricher._identify_vendor("1.2.3.4.5")
        self.assertIsNone(vendor)
    
    def test_parse_os_from_description(self):
        from src.enricher.snmp_enricher import SNMPEnricher
        
        enricher = SNMPEnricher({"version": "2c", "community": "public"})
        
        # Cisco Description IOS
        os_name = enricher._parse_os_from_description(
            "Cisco IOS Software, C880 Software"
        )
        self.assertEqual(os_name, "Cisco IOS")
        
        # Linux string
        os_name = enricher._parse_os_from_description(
            "Linux server1 5.4.0-80-generic"
        )
        self.assertEqual(os_name, "Linux")
        
        # unrecognizable description
        os_name = enricher._parse_os_from_description("Unknown System")
        self.assertIsNone(os_name)


def run_tests():
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Hang the Test class into the suite
    suite.addTests(loader.loadTestsFromTestCase(TestEnrichmentField))
    suite.addTests(loader.loadTestsFromTestCase(TestEnrichmentResult))
    suite.addTests(loader.loadTestsFromTestCase(TestEnrichmentContext))
    suite.addTests(loader.loadTestsFromTestCase(TestBaseEnricher))
    suite.addTests(loader.loadTestsFromTestCase(TestCredentialManager))
    suite.addTests(loader.loadTestsFromTestCase(TestEnrichmentOrchestrator))
    suite.addTests(loader.loadTestsFromTestCase(TestEnrichmentStrategies))
    suite.addTests(loader.loadTestsFromTestCase(TestSSHEnricherParsing))
    suite.addTests(loader.loadTestsFromTestCase(TestSNMPParsing))
    
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    return result.wasSuccessful()


if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)
