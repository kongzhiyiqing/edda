# Integration test entrance

import sys
import unittest
import time
from datetime import datetime

# import each test module
from test_end_to_end import (
    TestEndToEndFlow,
    TestCollectorToStorage,
    TestEnricherIntegration,
    TestCorrelatorIntegration,
    TestDataFlowIntegrity
)
from test_api_integration import (
    TestAPIHealth,
    TestAssetAPI,
    TestStatisticsAPI,
    TestTopologyAPI,
    TestDiscoveryAPI,
    TestAPIErrorHandling,
    TestDataIntegrity,
    TestAPIMiddleware
)


class TestRunner:
    
    def __init__(self):
        self.results = []
        self.start_time = None
        self.end_time = None
    
    def run_tests(self):
        
        print("=" * 70)
        print("虚拟资产发现系统 - 集成Test")
        print("=" * 70)
        print(f"开始时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print()
        
        self.start_time = time.time()
        
        # install suite
        loader = unittest.TestLoader()
        
        # e2e suite
        e2e_suite = unittest.TestSuite()
        e2e_suite.addTests(loader.loadTestsFromTestCase(TestEndToEndFlow))
        e2e_suite.addTests(loader.loadTestsFromTestCase(TestCollectorToStorage))
        e2e_suite.addTests(loader.loadTestsFromTestCase(TestEnricherIntegration))
        e2e_suite.addTests(loader.loadTestsFromTestCase(TestCorrelatorIntegration))
        e2e_suite.addTests(loader.loadTestsFromTestCase(TestDataFlowIntegrity))
        
        # API integration suite
        api_suite = unittest.TestSuite()
        api_suite.addTests(loader.loadTestsFromTestCase(TestAPIHealth))
        api_suite.addTests(loader.loadTestsFromTestCase(TestAssetAPI))
        api_suite.addTests(loader.loadTestsFromTestCase(TestStatisticsAPI))
        api_suite.addTests(loader.loadTestsFromTestCase(TestTopologyAPI))
        api_suite.addTests(loader.loadTestsFromTestCase(TestDiscoveryAPI))
        api_suite.addTests(loader.loadTestsFromTestCase(TestAPIErrorHandling))
        api_suite.addTests(loader.loadTestsFromTestCase(TestDataIntegrity))
        api_suite.addTests(loader.loadTestsFromTestCase(TestAPIMiddleware))
        
        # start running
        runner = unittest.TextTestRunner(verbosity=2)
        
        print("\n" + "=" * 70)
        print("模块 1: 端到端数据流Test")
        print("=" * 70)
        e2e_result = runner.run(e2e_suite)
        
        print("\n" + "=" * 70)
        print("模块 2: API 集成Test")
        print("=" * 70)
        api_result = runner.run(api_suite)
        
        self.end_time = time.time()
        
        # Generate report
        self.generate_report(e2e_result, api_result)
        
        # Return overall results
        return e2e_result.wasSuccessful() and api_result.wasSuccessful()
    
    def generate_report(self, e2e_result, api_result):
        
        duration = self.end_time - self.start_time
        
        # statistics
        e2e_tests = e2e_result.testsRun
        e2e_failures = len(e2e_result.failures)
        e2e_errors = len(e2e_result.errors)
        
        api_tests = api_result.testsRun
        api_failures = len(api_result.failures)
        api_errors = len(api_result.errors)
        
        total_tests = e2e_tests + api_tests
        total_failures = e2e_failures + api_failures
        total_errors = e2e_errors + api_errors
        total_success = total_tests - total_failures - total_errors
        
        print("\n" + "=" * 70)
        print("Test报告")
        print("=" * 70)
        print()
        print(f"端到端Test:")
        print(f"  运行: {e2e_tests}")
        print(f"  成功: {e2e_tests - e2e_failures - e2e_errors}")
        print(f"  失败: {e2e_failures}")
        print(f"  错误: {e2e_errors}")
        print()
        print(f"API 集成Test:")
        print(f"  运行: {api_tests}")
        print(f"  成功: {api_tests - api_failures - api_errors}")
        print(f"  失败: {api_failures}")
        print(f"  错误: {api_errors}")
        print()
        print("=" * 70)
        print(f"总计:")
        print(f"  运行: {total_tests}")
        print(f"  成功: {total_success}")
        print(f"  失败: {total_failures}")
        print(f"  错误: {total_errors}")
        print(f"  通过率: {(total_success / total_tests * 100):.1f}%")
        print(f"  耗时: {duration:.2f} 秒")
        print("=" * 70)
        
        # Failure details
        if e2e_result.failures or api_result.failures:
            print("\n失败的Test:")
            for test, trace in e2e_result.failures + api_result.failures:
                print(f"  ❌ {test}")
        
        if e2e_result.errors or api_result.errors:
            print("\n错误的Test:")
            for test, trace in e2e_result.errors + api_result.errors:
                print(f"  💥 {test}")
        
        print()
        if total_failures == 0 and total_errors == 0:
            print("✅ 所有Test通过！")
        else:
            print("⚠️  部分Test未通过")
        
        print()
        print(f"结束时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")


def main():
    runner = TestRunner()
    success = runner.run_tests()
    
    # return exit code
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
