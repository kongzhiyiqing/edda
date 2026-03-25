# Association Orchestrator

import logging
from typing import Dict, List, Optional, Set, Tuple, Any, Callable
from dataclasses import dataclass
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from enum import Enum

from .base import (
    BaseCorrelator, CorrelationResult, CorrelationContext,
    CorrelationMatch, CorrelationAction, MatchConfidence,
    CorrelationPipeline
)
from .entity_resolver import EntityResolver
from .fuzzy_matcher import FuzzyMatcher
from .deduplicator import Deduplicator, MergeStrategy, MergeResult
from .relationship_detector import RelationshipDetector
from ..repository.models import Asset, AssetRelationship


class CorrelationPhase(str, Enum):
    ENTITY_RESOLUTION = "entity_resolution"
    FUZZY_MATCHING = "fuzzy_matching"
    DEDUPLICATION = "deduplication"
    RELATIONSHIP_DISCOVERY = "relationship_discovery"


@dataclass
class CorrelationConfig:
    enable_entity_resolution: bool = True
    enable_fuzzy_matching: bool = True
    enable_deduplication: bool = True
    enable_relationship_discovery: bool = True
    
    # Threshold configuration
    exact_match_threshold: float = 0.95
    high_confidence_threshold: float = 0.85
    medium_confidence_threshold: float = 0.70
    
    # merge strategy
    merge_strategy: MergeStrategy = MergeStrategy.MERGE_ALL
    
    # Execute configuration
    max_workers: int = 4
    parallel_execution: bool = True


class CorrelationOrchestrator:
    
    def __init__(self, config: Optional[CorrelationConfig] = None):
        self.config = config or CorrelationConfig()
        self.logger = logging.getLogger(__name__)
        
        # Initialize component
        self.entity_resolver = EntityResolver()
        self.fuzzy_matcher = FuzzyMatcher()
        self.deduplicator = Deduplicator(self.config.merge_strategy)
        self.relationship_detector = RelationshipDetector()
        
        # result processor
        self.result_handlers: List[Callable[[CorrelationPhase, CorrelationResult], None]] = []
        
        # Statistics
        self.stats = {
            "total_processed": 0,
            "entities_resolved": 0,
            "fuzzy_matches": 0,
            "assets_merged": 0,
            "relationships_discovered": 0,
        }
    
    def register_result_handler(
        self,
        handler: Callable[[CorrelationPhase, CorrelationResult], None]
    ):
        self.result_handlers.append(handler)
    
    def _dispatch_result(self, phase: CorrelationPhase, result: CorrelationResult):
        for handler in self.result_handlers:
            try:
                handler(phase, result)
            except Exception as e:
                self.logger.error(f"Result handler error: {e}")
    
    def process(
        self,
        assets: List[Asset],
        existing_relationships: Optional[List[AssetRelationship]] = None
    ) -> "CorrelationProcessResult":
        start_time = datetime.utcnow()
        
        self.logger.info(f"Starting correlation process for {len(assets)} assets")
        
        # Phase 1: Entity Resolution
        entity_result = self._run_entity_resolution(assets)
        
        # Stage 2: Fuzzy matching
        fuzzy_result = self._run_fuzzy_matching(
            assets, entity_result.matches if entity_result else []
        )
        
        # Phase 3: De-duplication and merging
        merge_result = self._run_deduplication(
            assets, entity_result.matches if entity_result else []
        )
        
        # Get the merged asset list
        processed_assets = self._get_processed_assets(assets, merge_result)
        
        # Stage 4: Relationship Discovery
        relationship_result = self._run_relationship_discovery(
            processed_assets, existing_relationships or []
        )
        
        # Collect matches that require manual review
        pending_review = self._collect_pending_review(
            fuzzy_result.matches if fuzzy_result else []
        )
        
        duration = (datetime.utcnow() - start_time).total_seconds() * 1000
        
        self.logger.info(f"Correlation process completed in {duration:.2f}ms")
        
        return CorrelationProcessResult(
            success=True,
            original_count=len(assets),
            final_count=len(processed_assets),
            merged_assets=merge_result if isinstance(merge_result, dict) else {},
            new_relationships=relationship_result.new_relationships if relationship_result else [],
            pending_review=pending_review,
            duration_ms=duration,
            stats=self.stats.copy()
        )
    
    def _run_entity_resolution(
        self,
        assets: List[Asset]
    ) -> Optional[CorrelationResult]:
        if not self.config.enable_entity_resolution:
            return None
        
        self.logger.debug("Running entity resolution...")
        
        context = CorrelationContext(
            assets=assets,
            confidence_threshold=self.config.exact_match_threshold
        )
        
        result = self.entity_resolver.correlate(context)
        
        self.stats["entities_resolved"] = len(result.get_high_confidence_matches())
        
        self._dispatch_result(CorrelationPhase.ENTITY_RESOLUTION, result)
        
        return result
    
    def _run_fuzzy_matching(
        self,
        assets: List[Asset],
        entity_matches: List[CorrelationMatch]
    ) -> Optional[CorrelationResult]:
        if not self.config.enable_fuzzy_matching:
            return None
        
        self.logger.debug("Running fuzzy matching...")
        
        # Exclude assets that have been matched
        matched_asset_ids = set()
        for match in entity_matches:
            if match.confidence in (MatchConfidence.EXACT, MatchConfidence.HIGH):
                matched_asset_ids.add(match.asset_id_1)
                matched_asset_ids.add(match.asset_id_2)
        
        candidate_assets = [
            a for a in assets 
            if a.id not in matched_asset_ids
        ]
        
        context = CorrelationContext(
            assets=candidate_assets,
            confidence_threshold=self.config.medium_confidence_threshold
        )
        
        result = self.fuzzy_matcher.correlate(context)
        
        self.stats["fuzzy_matches"] = len(result.matches)
        
        self._dispatch_result(CorrelationPhase.FUZZY_MATCHING, result)
        
        return result
    
    def _run_deduplication(
        self,
        assets: List[Asset],
        entity_matches: List[CorrelationMatch]
    ) -> Optional[Dict[str, MergeResult]]:
        if not self.config.enable_deduplication:
            return None
        
        self.logger.debug("Running deduplication...")
        
        asset_map = {a.id: a for a in assets}
        
        # Batch deduplication
        merge_results = self.deduplicator.batch_deduplicate(
            entity_matches,
            asset_map,
            min_confidence=MatchConfidence.HIGH
        )
        
        self.stats["assets_merged"] = len(merge_results)
        
        # Create result objects for distribution
        result = CorrelationResult(
            success=True,
            action=CorrelationAction.MERGE,
            message=f"Merged {len(merge_results)} asset groups",
            matches=[
                CorrelationMatch(
                    asset_id_1=list(result.source_assets)[0] if result.source_assets else "",
                    asset_id_2=list(result.source_assets)[1] if len(result.source_assets) > 1 else "",
                    confidence=MatchConfidence.HIGH,
                    score=1.0
                )
                for result in merge_results.values()
            ]
        )
        
        self._dispatch_result(CorrelationPhase.DEDUPLICATION, result)
        
        return merge_results
    
    def _run_relationship_discovery(
        self,
        assets: List[Asset],
        existing_relationships: List[AssetRelationship]
    ) -> Optional[CorrelationResult]:
        if not self.config.enable_relationship_discovery:
            return None
        
        self.logger.debug("Running relationship discovery...")
        
        context = CorrelationContext(
            assets=assets,
            existing_relationships=existing_relationships
        )
        
        result = self.relationship_detector.discover(context)
        
        self.stats["relationships_discovered"] = len(result.new_relationships)
        
        self._dispatch_result(CorrelationPhase.RELATIONSHIP_DISCOVERY, result)
        
        return result
    
    def _get_processed_assets(
        self,
        original_assets: List[Asset],
        merge_results: Optional[Dict[str, MergeResult]]
    ) -> List[Asset]:
        if not merge_results:
            return original_assets
        
        # Collect all merged asset IDs
        merged_ids = set()
        for result in merge_results.values():
            merged_ids.update(result.source_assets)
        
        # Build the final list
        processed = []
        
        # Add unmerged assets
        for asset in original_assets:
            if asset.id not in merged_ids:
                processed.append(asset)
        
        # Add new merged assets
        for result in merge_results.values():
            if result.merged_asset:
                processed.append(result.merged_asset)
        
        return processed
    
    def _collect_pending_review(
        self,
        fuzzy_matches: List[CorrelationMatch]
    ) -> List[CorrelationMatch]:
        # Medium confidence matches require human review
        return [
            m for m in fuzzy_matches
            if m.confidence == MatchConfidence.MEDIUM
        ]
    
    def batch_process(
        self,
        asset_batches: List[List[Asset]],
        max_workers: Optional[int] = None
    ) -> List["CorrelationProcessResult"]:
        workers = max_workers or self.config.max_workers
        results = []
        
        if self.config.parallel_execution and len(asset_batches) > 1:
            with ThreadPoolExecutor(max_workers=workers) as executor:
                futures = {
                    executor.submit(self.process, batch): i
                    for i, batch in enumerate(asset_batches)
                }
                
                for future in as_completed(futures):
                    batch_idx = futures[future]
                    try:
                        result = future.result()
                        results.append((batch_idx, result))
                    except Exception as e:
                        self.logger.error(f"Batch {batch_idx} failed: {e}")
                        results.append((batch_idx, None))
        else:
            for i, batch in enumerate(asset_batches):
                result = self.process(batch)
                results.append((i, result))
        
        # Sort by original order
        results.sort(key=lambda x: x[0])
        return [r for _, r in results]
    
    def get_statistics(self) -> Dict[str, Any]:
        return {
            **self.stats,
            "config": {
                "enable_entity_resolution": self.config.enable_entity_resolution,
                "enable_fuzzy_matching": self.config.enable_fuzzy_matching,
                "enable_deduplication": self.config.enable_deduplication,
                "enable_relationship_discovery": self.config.enable_relationship_discovery,
                "merge_strategy": self.config.merge_strategy.value,
            }
        }
    
    def reset_statistics(self):
        self.stats = {
            "total_processed": 0,
            "entities_resolved": 0,
            "fuzzy_matches": 0,
            "assets_merged": 0,
            "relationships_discovered": 0,
        }


@dataclass
class CorrelationProcessResult:
    success: bool
    original_count: int
    final_count: int
    merged_assets: Dict[str, MergeResult]
    new_relationships: List[AssetRelationship]
    pending_review: List[CorrelationMatch]
    duration_ms: float
    stats: Dict[str, Any]
    processed_at: datetime = None
    
    def __post_init__(self):
        if self.processed_at is None:
            self.processed_at = datetime.utcnow()
    
    @property
    def reduction_ratio(self) -> float:
        if self.original_count == 0:
            return 0.0
        return (self.original_count - self.final_count) / self.original_count
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "success": self.success,
            "original_count": self.original_count,
            "final_count": self.final_count,
            "reduction_ratio": self.reduction_ratio,
            "merged_count": len(self.merged_assets),
            "relationship_count": len(self.new_relationships),
            "pending_review_count": len(self.pending_review),
            "duration_ms": self.duration_ms,
            "stats": self.stats,
        }
