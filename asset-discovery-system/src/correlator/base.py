# Correlator abstraction: matching rules, result bag, pipeline base class

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple, Any, Callable
from datetime import datetime
from enum import Enum

from ..repository.models import Asset, AssetRelationship


class MatchConfidence(float, Enum):
    EXACT = 1.0           # exact match
    HIGH = 0.85           # high confidence
    MEDIUM = 0.70         # medium confidence
    LOW = 0.55            # low confidence
    NONE = 0.0            # no match
    
    @classmethod
    def from_score(cls, score: float) -> "MatchConfidence":
        if score >= 0.95:
            return cls.EXACT
        elif score >= 0.85:
            return cls.HIGH
        elif score >= 0.70:
            return cls.MEDIUM
        elif score >= 0.55:
            return cls.LOW
        else:
            return cls.NONE


class CorrelationAction(str, Enum):
    MERGE = "merge"               # Consolidate assets
    LINK = "link"                 # build relationships
    UPDATE = "update"             # Change field
    FLAG_REVIEW = "flag_review"   # Flag manual review
    IGNORE = "ignore"             # skip / do nothing


@dataclass
class CorrelationMatch:
    asset_id_1: str
    asset_id_2: str
    confidence: MatchConfidence
    score: float                              # 0-1 detailed score
    matching_fields: Dict[str, Tuple[Any, Any]] = field(default_factory=dict)
    match_reason: str = ""                    # Match reason description
    correlation_rules: List[str] = field(default_factory=list)
    
    def to_tuple(self) -> Tuple[str, str]:
        return tuple(sorted([self.asset_id_1, self.asset_id_2]))
    
    def involves(self, asset_id: str) -> bool:
        return asset_id in (self.asset_id_1, self.asset_id_2)


@dataclass
class CorrelationResult:
    success: bool
    action: CorrelationAction
    message: str = ""
    
    # Match information
    matches: List[CorrelationMatch] = field(default_factory=list)
    
    # Operation result
    merged_asset: Optional[Asset] = None
    new_relationships: List[AssetRelationship] = field(default_factory=list)
    updated_assets: List[Asset] = field(default_factory=list)
    
    # Metadata
    processed_at: datetime = field(default_factory=datetime.utcnow)
    duration_ms: float = 0.0
    
    def get_matches_for_asset(self, asset_id: str) -> List[CorrelationMatch]:
        return [m for m in self.matches if m.involves(asset_id)]
    
    def get_high_confidence_matches(self) -> List[CorrelationMatch]:
        return [
            m for m in self.matches 
            if m.confidence in (MatchConfidence.EXACT, MatchConfidence.HIGH)
        ]


@dataclass
class CorrelationRule:
    name: str
    description: str
    field: str                    # Matching field name
    weight: float = 1.0           # Weight (0-1)
    exact_match: bool = False     # Whether to require an exact match
    case_sensitive: bool = False  # Is it case sensitive?
    threshold: float = 0.85       # Similarity threshold (fuzzy matching)
    enabled: bool = True
    
    def evaluate(self, value1: Any, value2: Any) -> float:
        if value1 is None or value2 is None:
            return 0.0
        
        # Convert to string for comparison
        str1 = str(value1)
        str2 = str(value2)
        
        if not self.case_sensitive:
            str1 = str1.lower()
            str2 = str2.lower()
        
        if self.exact_match:
            return 1.0 if str1 == str2 else 0.0
        
        # fuzzy match: string similarity ratio (thefuzz), good enough for now
        from thefuzz import fuzz
        score = fuzz.ratio(str1, str2) / 100.0
        return score if score >= self.threshold else 0.0


@dataclass
class CorrelationContext:
    # Assets to be associated
    assets: List[Asset] = field(default_factory=list)
    
    # Candidate assets (for matching)
    candidate_pool: List[Asset] = field(default_factory=list)
    
    # Known asset relationships
    existing_relationships: List[AssetRelationship] = field(default_factory=list)
    
    # Configuration parameters
    confidence_threshold: float = 0.70
    max_matches_per_asset: int = 10
    
    # Enable/disable specific rules
    enabled_rules: Optional[List[str]] = None
    disabled_rules: Optional[List[str]] = None
    
    def get_asset_by_id(self, asset_id: str) -> Optional[Asset]:
        for asset in self.assets:
            if asset.id == asset_id:
                return asset
        for asset in self.candidate_pool:
            if asset.id == asset_id:
                return asset
        return None


class BaseCorrelator(ABC):
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = logging.getLogger(self.__class__.__name__)
        self._enabled = self.config.get("enabled", True)
        self._rules: List[CorrelationRule] = []
        self._initialize_rules()
    
    @property
    def enabled(self) -> bool:
        return self._enabled
    
    @enabled.setter
    def enabled(self, value: bool):
        self._enabled = value
    
    @property
    @abstractmethod
    def name(self) -> str:
        pass
    
    @abstractmethod
    def correlate(self, context: CorrelationContext) -> CorrelationResult:
        pass
    
    def _initialize_rules(self):
        pass
    
    def add_rule(self, rule: CorrelationRule):
        self._rules.append(rule)
        self.logger.debug(f"Added rule: {rule.name}")
    
    def remove_rule(self, rule_name: str):
        self._rules = [r for r in self._rules if r.name != rule_name]
    
    def get_rules(self) -> List[CorrelationRule]:
        return [r for r in self._rules if r.enabled]
    
    def calculate_similarity(
        self,
        asset1: Asset,
        asset2: Asset
    ) -> Tuple[float, Dict[str, float]]:
        scores = {}
        total_weight = 0.0
        weighted_sum = 0.0
        
        for rule in self.get_rules():
            # Get field value
            value1 = self._get_field_value(asset1, rule.field)
            value2 = self._get_field_value(asset2, rule.field)
            
            if value1 is not None and value2 is not None:
                score = rule.evaluate(value1, value2)
                scores[rule.field] = score
                
                weighted_sum += score * rule.weight
                total_weight += rule.weight
        
        overall_score = weighted_sum / total_weight if total_weight > 0 else 0.0
        return overall_score, scores
    
    def _get_field_value(self, asset: Asset, field: str) -> Any:
        # direct attribute
        if hasattr(asset, field):
            return getattr(asset, field)
        
        # properties dictionary
        if field in asset.properties:
            return asset.properties[field]
        
        # Special field handling
        if field == "all_ips":
            return list(asset.get_all_ips())
        if field == "all_macs":
            return list(asset.get_all_macs())
        
        return None
    
    def _create_match(
        self,
        asset1: Asset,
        asset2: Asset,
        score: float,
        field_scores: Dict[str, float]
    ) -> CorrelationMatch:
        confidence = MatchConfidence.from_score(score)
        
        # Get matching field details
        matching_fields = {}
        for field, field_score in field_scores.items():
            if field_score > 0:
                value1 = self._get_field_value(asset1, field)
                value2 = self._get_field_value(asset2, field)
                matching_fields[field] = (value1, value2)
        
        # Generate match reason
        reasons = []
        if "primary_ip" in matching_fields:
            reasons.append(f"IP match: {matching_fields['primary_ip'][0]}")
        if "primary_mac" in matching_fields:
            reasons.append(f"MAC match: {matching_fields['primary_mac'][0]}")
        if "hostname" in matching_fields:
            reasons.append(f"Hostname match: {matching_fields['hostname'][0]}")
        
        return CorrelationMatch(
            asset_id_1=asset1.id,
            asset_id_2=asset2.id,
            confidence=confidence,
            score=score,
            matching_fields=matching_fields,
            match_reason="; ".join(reasons) if reasons else "Fuzzy match",
            correlation_rules=[r.name for r in self.get_rules()]
        )


class CorrelationPipeline:
    
    def __init__(self):
        self.correlators: List[BaseCorrelator] = []
        self.logger = logging.getLogger(__name__)
    
    def add_correlator(self, correlator: BaseCorrelator):
        self.correlators.append(correlator)
    
    def execute(
        self,
        context: CorrelationContext,
        stop_on_error: bool = False
    ) -> List[CorrelationResult]:
        results = []
        
        for correlator in self.correlators:
            if not correlator.enabled:
                continue
            
            try:
                self.logger.info(f"Executing correlator: {correlator.name}")
                result = correlator.correlate(context)
                results.append(result)
                
                # Update context (such as merged assets)
                if result.merged_asset:
                    self._update_context(context, result)
                
            except Exception as e:
                self.logger.error(f"Correlator {correlator.name} failed: {e}")
                if stop_on_error:
                    raise
        
        return results
    
    def _update_context(
        self,
        context: CorrelationContext,
        result: CorrelationResult
    ):
        # Remove merged assets and add new merged assets
        if result.merged_asset:
            merged_ids = set()
            for match in result.matches:
                if match.confidence in (MatchConfidence.EXACT, MatchConfidence.HIGH):
                    merged_ids.add(match.asset_id_1)
                    merged_ids.add(match.asset_id_2)
            
            context.assets = [
                a for a in context.assets 
                if a.id not in merged_ids
            ]
            context.assets.append(result.merged_asset)
