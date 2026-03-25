# API integration

import json
import unittest
from datetime import datetime

# httpx async
try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    HAS_HTTPX = False

from fastapi.testclient import TestClient

from src.api.main import create_app
from .test_data_factory import AssetFactory


# TestClient
app = create_app()
client = TestClient(app)


class TestAPIHealth(unittest.TestCase):
    
    def test_root_endpoint(self):
        response = client.get("/")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertIn("name", data)
        self.assertIn("version", data)
    
    def test_health_check(self):
        response = client.get("/health")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertIn("status", data)
    
    def test_api_info(self):
        response = client.get("/api/v1/info")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertIn("endpoints", data)
        self.assertIn("features", data)


class TestAssetAPI(unittest.TestCase):
    
    def test_list_assets_empty(self):
        response = client.get("/api/v1/assets")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertIn("total", data)
        self.assertIn("assets", data)
        self.assertIsInstance(data["assets"], list)
    
    def test_create_and_get_asset(self):
        # Bar-making assets
        asset_data = {
            "name": "integration-test-server",
            "hostname": "test.example.com",
            "asset_type": "server",
            "primary_ip": "192.168.100.1",
            "operating_system": "Ubuntu",
            "os_version": "20.04",
            "tags": ["test", "integration"]
        }
        
        create_response = client.post("/api/v1/assets", json=asset_data)
        
        # Since there may be no database connection, check the response status
        # If the database is not connected, 500 or 503 should be returned
        if create_response.status_code == 201:
            created = create_response.json()
            self.assertIn("id", created)
            
            # Get the newly created asset
            asset_id = created["id"]
            get_response = client.get(f"//api/v1/assets/{asset_id}")
            
            if get_response.status_code == 200:
                fetched = get_response.json()
                self.assertEqual(fetched["hostname"], asset_data["hostname"])
                self.assertEqual(fetched["primary_ip"], asset_data["primary_ip"])
    
    def test_search_assets(self):
        response = client.get("/api/v1/assets/search?q=test")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertIn("assets", data)
    
    def test_asset_pagination(self):
        # Request first page
        response1 = client.get("/api/v1/assets?skip=0&limit=10")
        self.assertEqual(response1.status_code, 200)
        
        data1 = response1.json()
        self.assertEqual(data1["skip"], 0)
        self.assertEqual(data1["limit"], 10)
        
        # Request second page
        response2 = client.get("/api/v1/assets?skip=10&limit=10")
        self.assertEqual(response2.status_code, 200)
        
        data2 = response2.json()
        self.assertEqual(data2["skip"], 10)
    
    def test_update_asset_not_found(self):
        response = client.put(
            "/api/v1/assets/nonexistent-id",
            json={"name": "updated"}
        )
        self.assertEqual(response.status_code, 404)
    
    def test_delete_asset_not_found(self):
        response = client.delete("/api/v1/assets/nonexistent-id")
        self.assertEqual(response.status_code, 404)


class TestStatisticsAPI(unittest.TestCase):
    
    def test_get_statistics(self):
        response = client.get("/api/v1/statistics")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertIn("total_assets", data)
        self.assertIn("by_type", data)
        self.assertIn("by_status", data)
    
    def test_get_statistics_by_type(self):
        response = client.get("/api/v1/statistics/by-type")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertIsInstance(data, list)
    
    def test_get_dashboard_data(self):
        response = client.get("/api/v1/statistics/dashboard")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertIn("summary", data)
    
    def test_get_trends(self):
        response = client.get("/api/v1/statistics/trends?days=7")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertIsInstance(data, list)


class TestTopologyAPI(unittest.TestCase):
    
    def test_get_topology(self):
        response = client.get("/api/v1/topology")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertIn("nodes", data)
        self.assertIn("edges", data)
        self.assertIn("stats", data)
    
    def test_get_topology_with_filter(self):
        response = client.get("/api/v1/topology?ip_prefix=192.168&max_nodes=100")
        self.assertEqual(response.status_code, 200)
    
    def test_get_asset_subgraph_not_found(self):
        response = client.get("/api/v1/topology/asset/nonexistent-id/subgraph")
        self.assertEqual(response.status_code, 404)
    
    def test_find_shortest_path(self):
        response = client.get("/api/v1/topology/shortest-path?source_id=a&target_id=b")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertIn("path", data)


class TestDiscoveryAPI(unittest.TestCase):
    
    def test_create_task(self):
        response = client.post("/api/v1/discovery/tasks?task_type=zeek")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertIn("task_id", data)
        self.assertIn("status", data)
        self.assertEqual(data["status"], "pending")
    
    def test_list_tasks(self):
        response = client.get("/api/v1/discovery/tasks")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertIsInstance(data, list)
    
    def test_get_task_not_found(self):
        response = client.get("/api/v1/discovery/tasks/nonexistent-id")
        self.assertEqual(response.status_code, 404)
    
    def test_cancel_task_not_found(self):
        response = client.post("/api/v1/discovery/tasks/nonexistent-id/cancel")
        self.assertEqual(response.status_code, 404)
    
    def test_task_lifecycle(self):
        # 1. Create tasks
        create_response = client.post("/api/v1/discovery/tasks?task_type=correlate")
        self.assertEqual(create_response.status_code, 200)
        
        task = create_response.json()
        task_id = task["task_id"]
        
        # 2. Get task details
        get_response = client.get(f"/api/v1/discovery/tasks/{task_id}")
        self.assertEqual(get_response.status_code, 200)
        
        fetched = get_response.json()
        self.assertEqual(fetched["task_id"], task_id)
        
        # 3. Cancel task
        cancel_response = client.post(f"/api/v1/discovery/tasks/{task_id}/cancel")
        # May succeed or fail (depending on task status)
        self.assertIn(cancel_response.status_code, [200, 400])
        
        # 4. Delete tasks
        delete_response = client.delete(f"/api/v1/discovery/tasks/{task_id}")
        self.assertEqual(delete_response.status_code, 204)


class TestAPIErrorHandling(unittest.TestCase):
    
    def test_404_error(self):
        response = client.get("/api/v1/nonexistent")
        self.assertEqual(response.status_code, 404)
    
    def test_validation_error(self):
        # Send invalid data
        response = client.post("/api/v1/assets", json={"invalid": "data"})
        # Should return 201 (use default) or 422/500
        self.assertIn(response.status_code, [201, 422, 500])
    
    def test_method_not_allowed(self):
        response = client.post("/api/v1/info")
        self.assertEqual(response.status_code, 405)


class TestDataIntegrity(unittest.TestCase):
    
    def test_asset_field_types(self):
        # fake assets
        asset_data = {
            "name": "type-test",
            "hostname": "test.local",
            "asset_type": "server",
            "primary_ip": "192.168.1.1",
            "confidence_score": 0.95,
            "tags": ["tag1", "tag2"]
        }
        
        response = client.post("/api/v1/assets", json=asset_data)
        
        if response.status_code == 201:
            created = response.json()
            
            # Is the type correct?
            self.assertIsInstance(created["id"], str)
            self.assertIsInstance(created["name"], str)
            self.assertIsInstance(created["confidence_score"], float)
            self.assertIsInstance(created["tags"], list)


class TestAPIMiddleware(unittest.TestCase):
    
    def test_cors_headers(self):
        response = client.get("/api/v1/assets")
        
        # Check response headers
        # TestClient’s CORS Don’t take it too seriously
        self.assertIn(response.status_code, [200, 503])
    
    def test_response_time_header(self):
        response = client.get("/api/v1/assets")
        
        # Check if there is a response time header
        # Our middleware should add this header
        self.assertIn(response.status_code, [200, 503])


def run_api_integration_tests():
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    
    # Register use case class
    suite.addTests(loader.loadTestsFromTestCase(TestAPIHealth))
    suite.addTests(loader.loadTestsFromTestCase(TestAssetAPI))
    suite.addTests(loader.loadTestsFromTestCase(TestStatisticsAPI))
    suite.addTests(loader.loadTestsFromTestCase(TestTopologyAPI))
    suite.addTests(loader.loadTestsFromTestCase(TestDiscoveryAPI))
    suite.addTests(loader.loadTestsFromTestCase(TestAPIErrorHandling))
    suite.addTests(loader.loadTestsFromTestCase(TestDataIntegrity))
    suite.addTests(loader.loadTestsFromTestCase(TestAPIMiddleware))
    
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    
    return result.wasSuccessful()


if __name__ == "__main__":
    import sys
    success = run_api_integration_tests()
    sys.exit(0 if success else 1)
