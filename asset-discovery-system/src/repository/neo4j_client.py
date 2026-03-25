# Neo4j glue: assets, relationships, dumb graph queries

import logging
from typing import List, Optional, Dict, Any, Tuple
from contextlib import contextmanager

from neo4j import GraphDatabase, Driver, Session, Transaction
from neo4j.exceptions import Neo4jError, ServiceUnavailable

from .models import Asset, AssetRelationship, AssetEvent, AssetType

logger = logging.getLogger(__name__)


class Neo4jClient:
    # Bolt connection, session context, a bunch of Cypher

    def __init__(self, uri: str, username: str, password: str, database: str = "neo4j"):
        self.uri = uri
        self.username = username
        self.password = password
        self.database = database
        self._driver: Optional[Driver] = None
        
    def connect(self) -> bool:
        try:
            self._driver = GraphDatabase.driver(
                self.uri,
                auth=(self.username, self.password)
            )
            # Give it a try
            self._driver.verify_connectivity()
            logger.info(f"Successfully connected to Neo4j at {self.uri}")
            return True
        except ServiceUnavailable as e:
            logger.error(f"Failed to connect to Neo4j: {e}")
            return False
        except Exception as e:
            logger.error(f"Unexpected error connecting to Neo4j: {e}")
            return False
    
    def close(self):
        if self._driver:
            self._driver.close()
            logger.info("Neo4j connection closed")
    
    @contextmanager
    def session(self):
        if not self._driver:
            raise RuntimeError("Database not connected. Call connect() first.")
        session = self._driver.session(database=self.database)
        try:
            yield session
        finally:
            session.close()
    
    def init_schema(self) -> bool:
        try:
            with self.session() as session:
                # Asset id is unique
                session.run("""
                    CREATE CONSTRAINT asset_id IF NOT EXISTS
                    FOR (a:Asset) REQUIRE a.id IS UNIQUE
                """)
                
                # IP index
                session.run("""
                    CREATE INDEX asset_ip IF NOT EXISTS
                    FOR (a:Asset) ON (a.primary_ip)
                """)
                
                # MAC index
                session.run("""
                    CREATE INDEX asset_mac IF NOT EXISTS
                    FOR (a:Asset) ON (a.primary_mac)
                """)
                
                # type index
                session.run("""
                    CREATE INDEX asset_type IF NOT EXISTS
                    FOR (a:Asset) ON (a.asset_type)
                """)
                
                # hostname index
                session.run("""
                    CREATE INDEX asset_hostname IF NOT EXISTS
                    FOR (a:Asset) ON (a.hostname)
                """)
                
                logger.info("Database schema initialized successfully")
                return True
                
        except Neo4jError as e:
            logger.error(f"Failed to initialize schema: {e}")
            return False
    
    def create_asset(self, asset: Asset) -> bool:
        try:
            with self.session() as session:
                # Convert model to dict
                asset_dict = asset.model_dump()
                
                # List/nested to be compressed into JSON string library
                import json
                network_interfaces = json.dumps(asset_dict.get('network_interfaces', []))
                services = json.dumps(asset_dict.get('services', []))
                properties = json.dumps(asset_dict.get('properties', {}))
                tags = asset_dict.get('tags', [])
                
                query = """
                MERGE (a:Asset {id: $id})
                SET a.name = $name,
                    a.hostname = $hostname,
                    a.display_name = $display_name,
                    a.asset_type = $asset_type,
                    a.category = $category,
                    a.tags = $tags,
                    a.primary_ip = $primary_ip,
                    a.primary_mac = $primary_mac,
                    a.network_interfaces = $network_interfaces,
                    a.services = $services,
                    a.operating_system = $operating_system,
                    a.os_version = $os_version,
                    a.architecture = $architecture,
                    a.properties = $properties,
                    a.discovery_method = $discovery_method,
                    a.discovery_source = $discovery_source,
                    a.first_seen = datetime($first_seen),
                    a.last_seen = datetime($last_seen),
                    a.last_updated = datetime($last_updated),
                    a.status = $status,
                    a.confidence_score = $confidence_score,
                    a.parent_id = $parent_id
                RETURN a
                """
                
                session.run(
                    query,
                    id=asset_dict['id'],
                    name=asset_dict.get('name'),
                    hostname=asset_dict.get('hostname'),
                    display_name=asset_dict.get('display_name'),
                    asset_type=asset_dict.get('asset_type'),
                    category=asset_dict.get('category'),
                    tags=tags,
                    primary_ip=asset_dict.get('primary_ip'),
                    primary_mac=asset_dict.get('primary_mac'),
                    network_interfaces=network_interfaces,
                    services=services,
                    operating_system=asset_dict.get('operating_system'),
                    os_version=asset_dict.get('os_version'),
                    architecture=asset_dict.get('architecture'),
                    properties=properties,
                    discovery_method=asset_dict.get('discovery_method'),
                    discovery_source=asset_dict.get('discovery_source'),
                    first_seen=asset_dict['first_seen'].isoformat(),
                    last_seen=asset_dict['last_seen'].isoformat(),
                    last_updated=asset_dict['last_updated'].isoformat(),
                    status=asset_dict.get('status'),
                    confidence_score=asset_dict.get('confidence_score'),
                    parent_id=asset_dict.get('parent_id')
                )
                
                # If there is a parent, draw the HOSTS side
                if asset.parent_id:
                    self._create_parent_relationship(session, asset.id, asset.parent_id)
                
                logger.debug(f"Asset created/updated: {asset.id} ({asset.hostname or asset.primary_ip})")
                return True
                
        except Exception as e:
            logger.error(f"Failed to create asset: {e}")
            return False
    
    def _create_parent_relationship(self, session: Session, child_id: str, parent_id: str):
        query = """
        MATCH (child:Asset {id: $child_id})
        MATCH (parent:Asset {id: $parent_id})
        MERGE (parent)-[r:HOSTS]->(child)
        SET r.discovered_at = datetime(),
            r.relationship_type = 'HOSTS'
        """
        session.run(query, child_id=child_id, parent_id=parent_id)
    
    def get_asset_by_id(self, asset_id: str) -> Optional[Asset]:
        try:
            with self.session() as session:
                result = session.run(
                    "MATCH (a:Asset {id: $id}) RETURN a",
                    id=asset_id
                )
                record = result.single()
                if record:
                    return self._node_to_asset(record["a"])
                return None
        except Exception as e:
            logger.error(f"Failed to get asset by ID: {e}")
            return None
    
    def get_asset_by_ip(self, ip: str) -> Optional[Asset]:
        try:
            with self.session() as session:
                # First look at the main IP
                result = session.run(
                    "MATCH (a:Asset {primary_ip: $ip}) RETURN a",
                    ip=ip
                )
                record = result.single()
                if record:
                    return self._node_to_asset(record["a"])
                
                # Then look for the IP in the network card, which is a bit more troublesome.
                result = session.run("""
                    MATCH (a:Asset)
                    WHERE a.network_interfaces CONTAINS $ip
                    RETURN a
                """, ip=ip)
                record = result.single()
                if record:
                    return self._node_to_asset(record["a"])
                
                return None
        except Exception as e:
            logger.error(f"Failed to get asset by IP: {e}")
            return None
    
    def search_assets(
        self,
        asset_type: Optional[AssetType] = None,
        status: Optional[str] = None,
        ip_prefix: Optional[str] = None,
        hostname_pattern: Optional[str] = None,
        limit: int = 100
    ) -> List[Asset]:
        try:
            with self.session() as session:
                conditions = ["1=1"]  # Base condition for easy concatenation
                params = {"limit": limit}
                
                if asset_type:
                    conditions.append("a.asset_type = $asset_type")
                    params["asset_type"] = asset_type.value
                
                if status:
                    conditions.append("a.status = $status")
                    params["status"] = status
                
                if ip_prefix:
                    conditions.append("a.primary_ip STARTS WITH $ip_prefix")
                    params["ip_prefix"] = ip_prefix
                
                if hostname_pattern:
                    conditions.append("a.hostname CONTAINS $hostname_pattern")
                    params["hostname_pattern"] = hostname_pattern
                
                where_clause = " AND ".join(conditions)
                
                query = f"""
                    MATCH (a:Asset)
                    WHERE {where_clause}
                    RETURN a
                    ORDER BY a.last_seen DESC
                    LIMIT $limit
                """
                
                result = session.run(query, **params)
                return [self._node_to_asset(record["a"]) for record in result]
                
        except Exception as e:
            logger.error(f"Failed to search assets: {e}")
            return []
    
    def create_relationship(
        self,
        source_id: str,
        target_id: str,
        rel_type: str,
        properties: Optional[Dict[str, Any]] = None
    ) -> bool:
        try:
            with self.session() as session:
                query = f"""
                MATCH (source:Asset {{id: $source_id}})
                MATCH (target:Asset {{id: $target_id}})
                MERGE (source)-[r:{rel_type}]->(target)
                SET r.discovered_at = datetime(),
                    r.properties = $properties
                RETURN r
                """
                
                import json
                session.run(
                    query,
                    source_id=source_id,
                    target_id=target_id,
                    properties=json.dumps(properties or {})
                )
                
                logger.debug(f"Relationship created: {source_id} -[{rel_type}]-> {target_id}")
                return True
                
        except Exception as e:
            logger.error(f"Failed to create relationship: {e}")
            return False
    
    def get_asset_neighbors(
        self,
        asset_id: str,
        relationship_type: Optional[str] = None,
        depth: int = 1
    ) -> List[Tuple[Asset, str, Asset]]:
        try:
            with self.session() as session:
                rel_filter = f"[:{relationship_type}]" if relationship_type else ""
                
                query = f"""
                MATCH (a:Asset {{id: $asset_id}})-{rel_filter}-(neighbor:Asset)
                RETURN a, neighbor, type(r) as rel_type
                LIMIT 100
                """
                
                result = session.run(query, asset_id=asset_id)
                neighbors = []
                for record in result:
                    source = self._node_to_asset(record["a"])
                    target = self._node_to_asset(record["neighbor"])
                    rel_type = record["rel_type"]
                    neighbors.append((source, rel_type, target))
                
                return neighbors
                
        except Exception as e:
            logger.error(f"Failed to get asset neighbors: {e}")
            return []
    
    def get_network_topology(self, ip_prefix: Optional[str] = None) -> Dict[str, Any]:
        try:
            with self.session() as session:
                where_clause = ""
                ip_filter = ""
                params = {}
                
                if ip_prefix:
                    ip_filter = "WHERE a.primary_ip STARTS WITH $ip_prefix"
                    params["ip_prefix"] = ip_prefix
                
                # Query 1: All points (including isolated)
                nodes_query = f"""
                MATCH (a:Asset)
                {ip_filter}
                RETURN a
                LIMIT 500
                """
                
                nodes_result = session.run(nodes_query, **params)
                nodes = {}
                
                for record in nodes_result:
                    node = record["a"]
                    nodes[node["id"]] = {
                        "id": node["id"],
                        "label": node.get("hostname") or node.get("primary_ip") or node["id"][:8],
                        "type": node.get("asset_type", "unknown"),
                        "ip": node.get("primary_ip"),
                        "status": node.get("status", "unknown")
                    }
                
                # Query 2: Edge, possibly none
                if ip_prefix:
                    where_clause = "WHERE a.primary_ip STARTS WITH $ip_prefix OR b.primary_ip STARTS WITH $ip_prefix"
                
                edges_query = f"""
                MATCH (a:Asset)-[r]->(b:Asset)
                {where_clause}
                RETURN a, r, b
                LIMIT 500
                """
                
                edges_result = session.run(edges_query, **params)
                edges = []
                
                for record in edges_result:
                    source = record["a"]
                    target = record["b"]
                    rel = record["r"]
                    
                    # All the points on the edge are collected into a collection
                    for node in [source, target]:
                        if node["id"] not in nodes:
                            nodes[node["id"]] = {
                                "id": node["id"],
                                "label": node.get("hostname") or node.get("primary_ip") or node["id"][:8],
                                "type": node.get("asset_type", "unknown"),
                                "ip": node.get("primary_ip"),
                                "status": node.get("status", "unknown")
                            }
                    
                    edges.append({
                        "source": source["id"],
                        "target": target["id"],
                        "type": type(rel).__name__,
                        "properties": dict(rel)
                    })
                
                return {
                    "nodes": list(nodes.values()),
                    "edges": edges
                }
                
        except Exception as e:
            logger.error(f"Failed to get network topology: {e}")
            return {"nodes": [], "edges": []}
    
    def get_statistics(self) -> Dict[str, Any]:
        try:
            with self.session() as session:
                # Number by type
                type_result = session.run("""
                    MATCH (a:Asset)
                    RETURN a.asset_type as type, count(a) as count
                    ORDER BY count DESC
                """)
                type_stats = {record["type"]: record["count"] for record in type_result}
                
                # total
                total_result = session.run("MATCH (a:Asset) RETURN count(a) as total")
                total = total_result.single()["total"]
                
                # Found it for the first time today
                from datetime import datetime, timedelta, timezone
                
                # Based on local calculation, starting and ending today
                # Dangdong Eighth District
                utc_now = datetime.now(timezone.utc)
                # Turn to Dongba
                beijing_offset = timedelta(hours=8)
                now_local = utc_now + beijing_offset
                today_start_local = now_local.replace(hour=0, minute=0, second=0, microsecond=0)
                today_end_local = now_local.replace(hour=23, minute=59, second=59, microsecond=999999)
                
                # Then convert it back to UTC to check the database
                today_start_utc = today_start_local - beijing_offset
                today_end_utc = today_end_local - beijing_offset
                
                # Cha appeared first today
                today_result = session.run("""
                    MATCH (a:Asset)
                    WHERE a.first_seen >= $today_start AND a.first_seen <= $today_end
                    RETURN a.id as id, a.hostname as hostname, a.primary_ip as ip, 
                           a.first_seen as first_seen, a.asset_type as asset_type
                    ORDER BY a.first_seen DESC
                """, today_start=today_start_utc, today_end=today_end_utc)
                
                today_discoveries = [dict(record) for record in today_result]
                
                # first appeared this week
                week_start_local = today_start_local - timedelta(days=today_start_local.weekday())
                week_start_utc = week_start_local - beijing_offset
                
                week_result = session.run("""
                    MATCH (a:Asset)
                    WHERE a.first_seen >= $week_start
                    RETURN count(a) as count
                """, week_start=week_start_utc)
                
                week_count = week_result.single()["count"]
                
                return {
                    "total_assets": total,
                    "by_type": type_stats,
                    "discovered_today": len(today_discoveries),
                    "discovered_this_week": week_count,
                    "today_discoveries": today_discoveries
                }
                
        except Exception as e:
            logger.error(f"Failed to get statistics: {e}")
            return {}
    
    def get_discovery_trends(self, days: int = 30) -> List[Dict[str, Any]]:
        try:
            with self.session() as session:
                from datetime import datetime, timedelta, timezone
                
                # The date range is calculated using East Eight.
                utc_now = datetime.now(timezone.utc)
                beijing_offset = timedelta(hours=8)
                now_local = utc_now + beijing_offset
                
                # Fight trend points
                trends = []
                for i in range(days - 1, -1, -1):
                    # 0:00 to 24:00 on the same day
                    day_local = now_local - timedelta(days=i)
                    day_start_local = day_local.replace(hour=0, minute=0, second=0, microsecond=0)
                    day_end_local = day_local.replace(hour=23, minute=59, second=59, microsecond=999999)
                    
                    # Convert UTC
                    day_start_utc = day_start_local - beijing_offset
                    day_end_utc = day_end_local - beijing_offset
                    
                    # Count how many new ones pop up this day
                    result = session.run("""
                        MATCH (a:Asset)
                        WHERE a.first_seen >= $day_start AND a.first_seen <= $day_end
                        RETURN count(a) as count
                    """, day_start=day_start_utc, day_end=day_end_utc)
                    
                    count = result.single()["count"]
                    
                    trends.append({
                        "timestamp": day_start_utc.isoformat(),
                        "count": count
                    })
                
                return trends
                
        except Exception as e:
            logger.error(f"Failed to get discovery trends: {e}")
            return []
    
    def _node_to_asset(self, node) -> Asset:
        import json
        from datetime import datetime
        
        properties = dict(node)
        
        # JSON field parsed back
        if "network_interfaces" in properties and properties["network_interfaces"]:
            try:
                properties["network_interfaces"] = json.loads(properties["network_interfaces"])
            except:
                properties["network_interfaces"] = []
        
        if "services" in properties and properties["services"]:
            try:
                properties["services"] = json.loads(properties["services"])
            except:
                properties["services"] = []
        
        if "properties" in properties and properties["properties"]:
            try:
                properties["properties"] = json.loads(properties["properties"])
            except:
                properties["properties"] = {}
        
        # Time fields are compatible with string and neo4j time
        for field in ["first_seen", "last_seen", "last_updated"]:
            if field in properties:
                value = properties[field]
                if isinstance(value, str):
                    try:
                        properties[field] = datetime.fromisoformat(value.replace('Z', '+00:00'))
                    except:
                        properties[field] = datetime.utcnow()
                elif hasattr(value, 'to_native'):  # neo4j.time.DateTime
                    try:
                        properties[field] = value.to_native()
                    except:
                        properties[field] = datetime.utcnow()
                elif isinstance(value, datetime):
                    pass  # Already datetime type
                else:
                    properties[field] = datetime.utcnow()
        
        return Asset(**properties)
    
    def delete_asset(self, asset_id: str) -> bool:
        try:
            with self.session() as session:
                session.run("""
                    MATCH (a:Asset {id: $id})
                    DETACH DELETE a
                """, id=asset_id)
                logger.info(f"Asset deleted: {asset_id}")
                return True
        except Exception as e:
            logger.error(f"Failed to delete asset: {e}")
            return False
