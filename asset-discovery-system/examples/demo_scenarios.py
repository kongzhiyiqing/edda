#!/usr/bin/env python3
# Virtual Asset Automatic Discovery System - Demo Script

import asyncio
import sys
from datetime import datetime
from typing import List

# Add project root directory to path
sys.path.insert(0, '.')

from src.repository.models import (
    Asset, AssetType, AssetStatus, NetworkInterface, 
    ServicePort, OSInfo, DiscoveryMethod
)
from src.repository.neo4j_client import Neo4jClient
from src.correlator.deduplicator import Deduplicator, MergeStrategy
from src.correlator.entity_resolver import EntityResolver, ResolutionResult


class DemoRunner:
    
    def __init__(self):
        self.neo4j_client = None
        self.assets_created = []
        
    async def init_neo4j(self):
        print("🔌 连接到 Neo4j 数据库...")
        try:
            self.neo4j_client = Neo4jClient(
                uri="bolt://localhost:7687",
                user="neo4j",
                password="password",
                database="neo4j"
            )
            self.neo4j_client.init_schema()
            print("✅ Neo4j 连接成功\n")
            return True
        except Exception as e:
            print(f"❌ Neo4j 连接失败: {e}")
            print("请确保 Neo4j 已启动: docker run -d --name neo4j -p 7474:7474 -p 7687:7687 -e NEO4J_AUTH=neo4j/password neo4j:latest")
            return False
    
    def print_section(self, title: str):
        print(f"\n{'='*60}")
        print(f"  {title}")
        print(f"{'='*60}\n")
    
    def print_asset(self, asset: Asset, indent: str = "  "):
        print(f"{indent}📦 资产: {asset.id}")
        print(f"{indent}   类型: {asset.asset_type.value}")
        print(f"{indent}   名称: {asset.name or 'N/A'}")
        if asset.network_interfaces:
            ips = [ni.ip_address for ni in asset.network_interfaces if ni.ip_address]
            print(f"{indent}   IP: {', '.join(ips)}")
        if asset.os_info:
            print(f"{indent}   OS: {asset.os_info.os_type} {asset.os_info.os_version or ''}")
        if asset.services:
            services = [f"{s.port}/{s.protocol}" for s in asset.services]
            print(f"{indent}   服务: {', '.join(services)}")
        print()


async def demo_scenario_1_basic_assets(runner: DemoRunner):
    runner.print_section("场景 1: 基础资产创建")
    
    # Create a web server
    web_server = Asset(
        name="web-server-01",
        asset_type=AssetType.SERVER,
        network_interfaces=[
            NetworkInterface(ip_address="192.168.1.10", mac_address="00:11:22:33:44:55")
        ],
        services=[
            ServicePort(port=80, protocol="tcp", service="HTTP"),
            ServicePort(port=443, protocol="tcp", service="HTTPS"),
            ServicePort(port=22, protocol="tcp", service="SSH")
        ],
        os_info=OSInfo(os_type="Linux", os_version="Ubuntu 20.04", os_family="Debian"),
        discovery_method=DiscoveryMethod.ACTIVE_SCAN,
        status=AssetStatus.ACTIVE,
        description="公司主 Web 服务器"
    )
    
    # Create database server
    db_server = Asset(
        name="db-server-01",
        asset_type=AssetType.SERVER,
        network_interfaces=[
            NetworkInterface(ip_address="192.168.1.11", mac_address="00:11:22:33:44:66")
        ],
        services=[
            ServicePort(port=3306, protocol="tcp", service="MySQL"),
            ServicePort(port=22, protocol="tcp", service="SSH")
        ],
        os_info=OSInfo(os_type="Linux", os_version="CentOS 8", os_family="RedHat"),
        discovery_method=DiscoveryMethod.ACTIVE_SCAN,
        status=AssetStatus.ACTIVE,
        description="主数据库服务器"
    )
    
    # Create a virtual machine
    vm_server = Asset(
        name="vm-dev-01",
        asset_type=AssetType.VIRTUAL_MACHINE,
        network_interfaces=[
            NetworkInterface(ip_address="192.168.1.20", mac_address="00:11:22:33:44:77")
        ],
        services=[
            ServicePort(port=3389, protocol="tcp", service="RDP"),
            ServicePort(port=5985, protocol="tcp", service="WinRM")
        ],
        os_info=OSInfo(os_type="Windows", os_version="Windows Server 2019"),
        discovery_method=DiscoveryMethod.VMWARE_API,
        status=AssetStatus.ACTIVE,
        description="开发Test虚拟机"
    )
    
    # Create network device
    switch = Asset(
        name="core-switch-01",
        asset_type=AssetType.NETWORK_DEVICE,
        network_interfaces=[
            NetworkInterface(ip_address="192.168.1.1", mac_address="00:11:22:33:44:88")
        ],
        services=[
            ServicePort(port=23, protocol="tcp", service="Telnet"),
            ServicePort(port=161, protocol="udp", service="SNMP")
        ],
        discovery_method=DiscoveryMethod.SNMP,
        status=AssetStatus.ACTIVE,
        description="核心交换机"
    )
    
    # Create workstation
    workstation = Asset(
        name="workstation-hr-01",
        asset_type=AssetType.WORKSTATION,
        network_interfaces=[
            NetworkInterface(ip_address="192.168.1.100", mac_address="00:11:22:33:44:99")
        ],
        services=[],
        os_info=OSInfo(os_type="Windows", os_version="Windows 10"),
        discovery_method=DiscoveryMethod.PASSIVE_TRAFFIC,
        status=AssetStatus.ACTIVE,
        description="HR 部门工作站"
    )
    
    assets = [web_server, db_server, vm_server, switch, workstation]
    
    print(f"创建 {len(assets)} 个mock资产:\n")
    for asset in assets:
        runner.print_asset(asset)
    
    # Save to Neo4j
    print("💾 保存资产到 Neo4j...")
    for asset in assets:
        await runner.neo4j_client.create_asset(asset)
        runner.assets_created.append(asset.id)
    
    print(f"✅ 成功保存 {len(assets)} 个资产到数据库\n")
    return assets


async def demo_scenario_2_duplicates(runner: DemoRunner):
    runner.print_section("场景 2: 重复资产检测和合并")
    
    print("mock场景：同一台服务器通过不同方式发现\n")
    
    # Zeek traffic path
    asset_zeek = Asset(
        id="zeek-discovered-001",
        name="server-from-zeek",
        asset_type=AssetType.SERVER,
        network_interfaces=[
            NetworkInterface(ip_address="10.0.0.50", mac_address="aa:bb:cc:dd:ee:ff")
        ],
        services=[
            ServicePort(port=80, protocol="tcp"),
            ServicePort(port=443, protocol="tcp")
        ],
        os_info=OSInfo(os_type="Linux"),  # partial information
        discovery_method=DiscoveryMethod.PASSIVE_TRAFFIC,
        first_seen=datetime(2026, 1, 1, 10, 0, 0),
        last_seen=datetime(2026, 1, 1, 10, 0, 0)
    )
    
    # SNMP scan the same station
    asset_snmp = Asset(
        id="snmp-discovered-001",
        name="server-from-snmp",
        asset_type=AssetType.SERVER,
        network_interfaces=[
            NetworkInterface(ip_address="10.0.0.50", mac_address="aa:bb:cc:dd:ee:ff")
        ],
        services=[
            ServicePort(port=22, protocol="tcp", service="SSH"),
            ServicePort(port=161, protocol="udp", service="SNMP")
        ],
        hardware_info={"vendor": "Dell", "model": "PowerEdge R740"},
        discovery_method=DiscoveryMethod.SNMP,
        first_seen=datetime(2026, 1, 2, 14, 30, 0),
        last_seen=datetime(2026, 1, 2, 14, 30, 0)
    )
    
    print("资产 1 - 来自 Zeek 流量分析:")
    runner.print_asset(asset_zeek)
    
    print("资产 2 - 来自 SNMP 扫描（同一台机器）:")
    runner.print_asset(asset_snmp)
    
    # Entity resolution
    print("🔍 执行实体解析...")
    resolver = EntityResolver()
    result = resolver.resolve_pair(asset_zeek, asset_snmp)
    
    print(f"匹配结果: {result.status.value}")
    print(f"置信度: {result.confidence:.2f}")
    print(f"匹配字段: {', '.join(result.matched_fields)}\n")
    
    # Remove duplicates and merge
    print("🔄 使用 MERGE_ALL 策略合并资产...")
    dedup = Deduplicator()
    merge_result = dedup.deduplicate_group(
        [asset_zeek, asset_snmp], 
        MergeStrategy.MERGE_ALL
    )
    
    print("合并后的资产:")
    runner.print_asset(merge_result.merged_asset)
    
    print(f"合并策略: {merge_result.strategy_used.value}")
    print(f"解决的冲突: {merge_result.conflicts_resolved}\n")
    
    # Save merged assets
    await runner.neo4j_client.create_asset(merge_result.merged_asset)
    runner.assets_created.append(merge_result.merged_asset.id)
    
    print("✅ 合并后的资产已保存\n")


async def demo_scenario_3_query_assets(runner: DemoRunner):
    runner.print_section("场景 3: 资产查询和统计")
    
    # Get all assets
    print("📊 查询所有资产...")
    all_assets = await runner.neo4j_client.get_all_assets()
    print(f"数据库中共有 {len(all_assets)} 个资产\n")
    
    # Statistics by type
    print("📈 按类型统计:")
    type_count = {}
    for asset in all_assets:
        t = asset.asset_type.value
        type_count[t] = type_count.get(t, 0) + 1
    
    for asset_type, count in sorted(type_count.items()):
        bar = "█" * count
        print(f"  {asset_type:20s}: {bar} ({count})")
    print()
    
    # Query specific types of assets
    print("🔍 查询所有服务器 (SERVER):")
    servers = await runner.neo4j_client.get_assets_by_type(AssetType.SERVER)
    for server in servers[:3]:  # Only show first 3
        runner.print_asset(server)
    
    # Query by IP
    if all_assets:
        sample_ip = all_assets[0].network_interfaces[0].ip_address if all_assets[0].network_interfaces else None
        if sample_ip:
            print(f"🔍 查询 IP 为 {sample_ip} 的资产:")
            asset = await runner.neo4j_client.get_asset_by_ip(sample_ip)
            if asset:
                runner.print_asset(asset)


async def demo_scenario_4_relationships(runner: DemoRunner):
    runner.print_section("场景 4: 资产关系创建")
    
    from src.repository.models import AssetRelationship, RelationshipType
    
    # Get existing assets
    assets = await runner.neo4j_client.get_all_assets()
    if len(assets) < 2:
        print("资产数量不足，跳过关系创建")
        return
    
    # Create a network connection relationship
    print("🔗 创建网络连接关系...")
    
    # Web server <-> database server
    rel1 = AssetRelationship(
        source_id=assets[0].id,
        target_id=assets[1].id,
        relationship_type=RelationshipType.NETWORK,
        properties={
            "connection_type": "database",
            "port": 3306,
            "frequency": "high"
        }
    )
    await runner.neo4j_client.create_relationship(rel1)
    print(f"  创建关系: {assets[0].name or assets[0].id} --[NETWORK]--> {assets[1].name or assets[1].id}")
    
    # Switch connects to all assets
    network_device = None
    for asset in assets:
        if asset.asset_type == AssetType.NETWORK_DEVICE:
            network_device = asset
            break
    
    if network_device:
        for asset in assets:
            if asset.id != network_device.id and asset.network_interfaces:
                rel = AssetRelationship(
                    source_id=network_device.id,
                    target_id=asset.id,
                    relationship_type=RelationshipType.NETWORK,
                    properties={"connection_type": "switch_port"}
                )
                await runner.neo4j_client.create_relationship(rel)
        print(f"  核心交换机连接到 {len(assets)-1} 个资产\n")
    
    # query relationship
    print("📊 查询资产关系...")
    if len(assets) >= 2:
        relationships = await runner.neo4j_client.get_asset_relationships(assets[0].id)
        print(f"资产 {assets[0].name or assets[0].id} 的关系:")
        for rel in relationships:
            print(f"  {rel.relationship_type.value} -> {rel.target_id}")


async def demo_cleanup(runner: DemoRunner):
    print("\n" + "="*60)
    print("  清理演示数据")
    print("="*60 + "\n")
    
    print("🗑️  删除演示创建的资产...")
    # Clear all assets (please be careful when using it)
    await runner.neo4j_client.run_query("MATCH (a:Asset) DETACH DELETE a")
    print("✅ 演示数据已清理\n")


async def main():
    print("\n" + "="*60)
    print("  虚拟资产自动发现系统 - 演示脚本")
    print("="*60)
    
    runner = DemoRunner()
    
    # Initialize Neo4j
    if not await runner.init_neo4j():
        return 1
    
    try:
        # Run the demo scenario
        await demo_scenario_1_basic_assets(runner)
        await demo_scenario_2_duplicates(runner)
        await demo_scenario_3_query_assets(runner)
        await demo_scenario_4_relationships(runner)
        
        # Summarize
        print("\n" + "="*60)
        print("  演示完成!")
        print("="*60)
        print(f"\n📊 演示统计:")
        print(f"  - 创建的资产: {len(runner.assets_created)}")
        print(f"\n🌐 访问地址:")
        print(f"  - Web 界面: http://localhost:8501")
        print(f"  - API 文档: http://localhost:8000/docs")
        print(f"  - Neo4j: http://localhost:7474 (neo4j/password)")
        print(f"\n💡 提示: 演示数据保留在数据库中，可以继续在 Web 界面中查看")
        print(f"        如需清理，取消注释 demo_cleanup() 调用")
        print()
        
        # Optional: Clean data
        # await demo_cleanup(runner) Don’t delete it yet
        
    except Exception as e:
        print(f"\n❌ 演示出错: {e}")
        import traceback
        traceback.print_exc()
        return 1
    
    return 0


if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)
