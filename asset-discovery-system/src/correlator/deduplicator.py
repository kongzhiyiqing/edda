# Deduplication engine

import logging
from typing import Dict, List, Optional, Set, Tuple, Any
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from collections import defaultdict

from .base import (
    CorrelationMatch, MatchConfidence, CorrelationAction
)
from ..repository.models import Asset, AssetType, NetworkInterface, ServicePort


class MergeStrategy(str, Enum):
    KEEP_NEWEST = "keep_newest"           # Keep the latest data
    KEEP_OLDEST = "keep_oldest"           # Keep the oldest data
    KEEP_MOST_COMPLETE = "keep_most_complete"  # Keep the most complete
    KEEP_HIGHEST_CONFIDENCE = "keep_highest_confidence"  # retain high confidence
    MERGE_ALL = "merge_all"               # Merge all data
    MANUAL_REVIEW = "manual_review"       # Flag manual review


@dataclass
class MergeConflict:
    field: str
    value1: Any
    value2: Any
    resolution: Optional[Any] = None


@dataclass
class MergeResult:
    success: bool
    merged_asset: Optional[Asset] = None
    source_assets: List[str] = None
    strategy: MergeStrategy = MergeStrategy.MERGE_ALL
    conflicts: List[MergeConflict] = None
    message: str = ""
    
    def __post_init__(self):
        if self.source_assets is None:
            self.source_assets = []
        if self.conflicts is None:
            self.conflicts = []


class Deduplicator:
    
    def __init__(self, strategy: MergeStrategy = MergeStrategy.MERGE_ALL):
        self.strategy = strategy
        self.logger = logging.getLogger(__name__)
        
        # Field priority (used to resolve conflicts)
        self.field_priority = {
            "primary_ip": 10,
            "primary_mac": 9,
            "hostname": 8,
            "asset_type": 7,
            "operating_system": 6,
            "name": 5,
        }
    
    def merge(
        self,
        assets_with_confidence: List[Tuple[Asset, MatchConfidence]],
        preferred_strategy: Optional[MergeStrategy] = None
    ) -> MergeResult:
        if not assets_with_confidence:
            return MergeResult(success=False, message="No assets to merge")
        
        if len(assets_with_confidence) == 1:
            asset, _ = assets_with_confidence[0]
            return MergeResult(
                success=True,
                merged_asset=asset,
                source_assets=[asset.id],
                message="Single asset, no merge needed"
            )
        
        strategy = preferred_strategy or self.strategy
        
        # Choose the main asset according to the strategy
        primary_asset = self._select_primary_asset(
            assets_with_confidence, strategy
        )
        
        if not primary_asset:
            return MergeResult(success=False, message="Failed to select primary asset")
        
        # Perform merge (Pydantic v2: prefer model_copy instead of deprecated copy())
        merged = primary_asset.model_copy(deep=True)
        conflicts = []
        
        for asset, confidence in assets_with_confidence:
            if asset.id == primary_asset.id:
                continue
            
            # merge fields
            field_conflicts = self._merge_fields(merged, asset, confidence)
            conflicts.extend(field_conflicts)
            
            # record source
            if asset.id not in merged.properties.get("merged_from", []):
                merged.properties.setdefault("merged_from", []).append(asset.id)
        
        # Update metadata
        merged.properties["merge_timestamp"] = datetime.utcnow().isoformat()
        merged.properties["merge_strategy"] = strategy.value
        merged.properties["merge_conflict_count"] = len(conflicts)
        merged.last_updated = datetime.utcnow()
        
        return MergeResult(
            success=True,
            merged_asset=merged,
            source_assets=[a.id for a, _ in assets_with_confidence],
            strategy=strategy,
            conflicts=conflicts,
            message=f"Successfully merged {len(assets_with_confidence)} assets"
        )
    
    def merge_from_match(
        self,
        match: CorrelationMatch,
        asset_map: Dict[str, Asset]
    ) -> MergeResult:
        asset1 = asset_map.get(match.asset_id_1)
        asset2 = asset_map.get(match.asset_id_2)
        
        if not asset1 or not asset2:
            return MergeResult(success=False, message="Assets not found")
        
        return self.merge([
            (asset1, match.confidence),
            (asset2, match.confidence)
        ])
    
    def _select_primary_asset(
        self,
        assets_with_confidence: List[Tuple[Asset, MatchConfidence]],
        strategy: MergeStrategy
    ) -> Optional[Asset]:
        if strategy == MergeStrategy.KEEP_NEWEST:
            return max(
                assets_with_confidence,
                key=lambda x: x[0].last_updated or datetime.min
            )[0]
        
        elif strategy == MergeStrategy.KEEP_OLDEST:
            return min(
                assets_with_confidence,
                key=lambda x: x[0].first_seen or datetime.max
            )[0]
        
        elif strategy == MergeStrategy.KEEP_MOST_COMPLETE:
            # Calculate the completeness score for each asset
            def completeness_score(item):
                asset, _ = item
                score = 0
                if asset.primary_ip:
                    score += 10
                if asset.primary_mac:
                    score += 10
                if asset.hostname:
                    score += 8
                if asset.operating_system:
                    score += 5
                if asset.name:
                    score += 3
                score += len(asset.services) * 2
                score += len(asset.properties) * 1
                return score
            
            return max(assets_with_confidence, key=completeness_score)[0]
        
        elif strategy == MergeStrategy.KEEP_HIGHEST_CONFIDENCE:
            return max(assets_with_confidence, key=lambda x: x[1].value)[0]
        
        elif strategy in (MergeStrategy.MERGE_ALL, MergeStrategy.MANUAL_REVIEW):
            # By default, the one with the highest confidence or the most complete data is selected.
            highest_confidence = max(assets_with_confidence, key=lambda x: x[1].value)
            most_complete = self._select_primary_asset(
                assets_with_confidence, MergeStrategy.KEEP_MOST_COMPLETE
            )
            conf_values = [c.value for _, c in assets_with_confidence]
            best = max(conf_values)
            runner_ups = [v for v in conf_values if v < best]
            # All tied at the top → pick the more complete row
            if not runner_ups:
                return most_complete
            runner_up = max(runner_ups)
            if best - runner_up < 0.1:
                return most_complete
            return highest_confidence[0]
        
        return assets_with_confidence[0][0]
    
    def _merge_fields(
        self,
        target: Asset,
        source: Asset,
        confidence: MatchConfidence
    ) -> List[MergeConflict]:
        conflicts = []
        
        # Combine basic fields
        for field in ["name", "hostname", "operating_system", "os_version"]:
            conflict = self._merge_field(
                target, source, field, confidence
            )
            if conflict:
                conflicts.append(conflict)
        
        # Merge network interfaces (remove duplication)
        self._merge_network_interfaces(target, source)
        
        # Merge service (duplication removal)
        self._merge_services(target, source)
        
        # properties knead together
        self._merge_properties(target, source)
        
        # Merge tags
        self._merge_tags(target, source)
        
        # Update confidence
        target.confidence_score = max(
            target.confidence_score,
            confidence.value
        )
        
        # Update timestamp
        target.last_seen = max(target.last_seen, source.last_seen)
        
        return conflicts
    
    def _merge_field(
        self,
        target: Asset,
        source: Asset,
        field: str,
        confidence: MatchConfidence
    ) -> Optional[MergeConflict]:
        target_value = getattr(target, field)
        source_value = getattr(source, field)
        
        # If the source value is empty, no processing is performed
        if not source_value:
            return None
        
        # If the target value is empty, copy it directly
        if not target_value:
            setattr(target, field, source_value)
            return None
        
        # If the values ​​are the same, do not process
        if target_value == source_value:
            return None
        
        # Handle conflicts according to policy
        if self.strategy == MergeStrategy.KEEP_NEWEST:
            if source.last_updated > target.last_updated:
                setattr(target, field, source_value)
        
        elif self.strategy == MergeStrategy.KEEP_OLDEST:
            if source.first_seen < target.first_seen:
                setattr(target, field, source_value)
        
        elif self.strategy == MergeStrategy.KEEP_MOST_COMPLETE:
            # Prefer longer ones (usually more complete)
            if len(str(source_value)) > len(str(target_value)):
                setattr(target, field, source_value)
        
        elif self.strategy == MergeStrategy.MERGE_ALL:
            # For string fields, try merging (keep more verbose)
            if isinstance(target_value, str) and isinstance(source_value, str):
                if len(source_value) > len(target_value):
                    setattr(target, field, source_value)
            
            # Conflicts are logged but not overridden
            return MergeConflict(
                field=field,
                value1=target_value,
                value2=source_value
            )
        
        return None
    
    def _merge_network_interfaces(self, target: Asset, source: Asset):
        existing_macs = {iface.mac_address for iface in target.network_interfaces}
        existing_ips = {iface.ip_address for iface in target.network_interfaces}
        
        for iface in source.network_interfaces:
            # Check if MAC already exists
            if iface.mac_address and iface.mac_address in existing_macs:
                continue
            
            # Check if the IP already exists
            if iface.ip_address and iface.ip_address in existing_ips:
                continue
            
            target.network_interfaces.append(iface)
            
            if iface.mac_address:
                existing_macs.add(iface.mac_address)
            if iface.ip_address:
                existing_ips.add(iface.ip_address)
        
        # Update primary MAC
        if not target.primary_mac and source.primary_mac:
            target.primary_mac = source.primary_mac
    
    def _merge_services(self, target: Asset, source: Asset):
        existing = {(s.port, s.protocol) for s in target.services}
        
        for service in source.services:
            key = (service.port, service.protocol)
            if key not in existing:
                target.services.append(service)
                existing.add(key)
        
        # Merge open port list
        target.open_ports = list(set(target.open_ports + source.open_ports))
    
    def _merge_properties(self, target: Asset, source: Asset):
        # The properties of the target are retained, supplemented by those of the source
        for key, value in source.properties.items():
            if key not in target.properties:
                target.properties[key] = value
            elif isinstance(target.properties[key], list) and isinstance(value, list):
                # Merge list (remove duplicates)
                combined = list(set(target.properties[key] + value))
                target.properties[key] = combined
            elif isinstance(target.properties[key], dict) and isinstance(value, dict):
                # merge dictionaries
                target.properties[key].update(value)
    
    def _merge_tags(self, target: Asset, source: Asset):
        target.tags = list(set(target.tags + source.tags))
    
    def batch_deduplicate(
        self,
        matches: List[CorrelationMatch],
        asset_map: Dict[str, Asset],
        min_confidence: MatchConfidence = MatchConfidence.HIGH
    ) -> Dict[str, MergeResult]:
        results = {}
        
        # Filter by confidence
        high_confidence_matches = [
            m for m in matches 
            if m.confidence.value >= min_confidence.value
        ]
        
        # Build matching graph
        match_graph = defaultdict(set)
        for match in high_confidence_matches:
            match_graph[match.asset_id_1].add(match.asset_id_2)
            match_graph[match.asset_id_2].add(match.asset_id_1)
        
        # Find connected components (repeating assets for each group)
        visited = set()
        groups = []
        
        def dfs(node, group):
            visited.add(node)
            group.append(node)
            for neighbor in match_graph[node]:
                if neighbor not in visited:
                    dfs(neighbor, group)
        
        for node in match_graph:
            if node not in visited:
                group = []
                dfs(node, group)
                if len(group) > 1:
                    groups.append(group)
        
        # Merge each group
        for group in groups:
            assets_with_confidence = []
            for asset_id in group:
                asset = asset_map.get(asset_id)
                if asset:
                    # Find the highest match confidence for this asset
                    max_confidence = MatchConfidence.LOW
                    for match in high_confidence_matches:
                        if match.involves(asset_id):
                            if match.confidence.value > max_confidence.value:
                                max_confidence = match.confidence
                    
                    assets_with_confidence.append((asset, max_confidence))
            
            if len(assets_with_confidence) > 1:
                result = self.merge(assets_with_confidence)
                if result.success and result.merged_asset:
                    results[result.merged_asset.id] = result
        
        return results
