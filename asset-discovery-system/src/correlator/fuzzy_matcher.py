# fuzzy matcher

import logging
import ipaddress
from typing import Dict, List, Optional, Set, Tuple, Any
from dataclasses import dataclass
from datetime import datetime

from .base import (
    BaseCorrelator, CorrelationResult, CorrelationContext,
    CorrelationMatch, CorrelationRule, CorrelationAction,
    MatchConfidence
)
from ..repository.models import Asset

# Try importing thefuzz
try:
    from thefuzz import fuzz
    from thefuzz import process as fuzz_process
    THEFUZZ_AVAILABLE = True
except ImportError:
    THEFUZZ_AVAILABLE = False
    # Simple fallback implementation
    class fuzz:
        @staticmethod
        def ratio(s1: str, s2: str) -> int:
            # Simple similarity calculation
            if s1 == s2:
                return 100
            # Calculate the proportion of identical characters
            set1, set2 = set(s1.lower()), set(s2.lower())
            if not set1 or not set2:
                return 0
            intersection = len(set1 & set2)
            union = len(set1 | set2)
            return int((intersection / union) * 100) if union > 0 else 0
        
        @staticmethod
        def partial_ratio(s1: str, s2: str) -> int:
            # simple partial match
            s1_lower, s2_lower = s1.lower(), s2.lower()
            if s1_lower in s2_lower or s2_lower in s1_lower:
                return 80
            return fuzz.ratio(s1, s2)
        
        @staticmethod
        def token_sort_ratio(s1: str, s2: str) -> int:
            return fuzz.ratio(s1, s2)


class FuzzyMatcher(BaseCorrelator):
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        cfg = config or {}
        # Before super(): BaseCorrelator.__init__ calls _initialize_rules().
        self._hostname_threshold = cfg.get("hostname_threshold", 80)
        self._name_threshold = cfg.get("name_threshold", 75)
        self._subnet_match_enabled = cfg.get("enable_subnet_matching", True)
        self._service_match_enabled = cfg.get("enable_service_matching", True)
        self._max_comparisons = cfg.get("max_comparisons", 10000)
        super().__init__(config)
        self.logger = logging.getLogger(__name__)
        
        if not THEFUZZ_AVAILABLE:
            self.logger.warning("thefuzz not installed. Using basic fallback implementation.")
    
    @property
    def name(self) -> str:
        return "FuzzyMatcher"
    
    def _initialize_rules(self):
        # Hostname fuzzy matching
        self.add_rule(CorrelationRule(
            name="fuzzy_hostname_match",
            description="Fuzzy hostname matching",
            field="hostname",
            weight=0.8,
            exact_match=False,
            case_sensitive=False,
            threshold=self._hostname_threshold / 100.0
        ))
        
        # Asset name fuzzy matching
        self.add_rule(CorrelationRule(
            name="fuzzy_name_match",
            description="Fuzzy asset name matching",
            field="name",
            weight=0.7,
            exact_match=False,
            case_sensitive=False,
            threshold=self._name_threshold / 100.0
        ))
    
    def correlate(self, context: CorrelationContext) -> CorrelationResult:
        start_time = datetime.utcnow()
        
        matches = []
        all_assets = context.assets + context.candidate_pool
        
        # Check if the number of comparisons exceeds the limit
        comparison_count = len(all_assets) * (len(all_assets) - 1) / 2
        if comparison_count > self._max_comparisons:
            self.logger.warning(
                f"Too many comparisons ({comparison_count}), "
                f"limiting to {self._max_comparisons}"
            )
            # Compare only the first N asset pairs
            all_assets = all_assets[:int((self._max_comparisons * 2) ** 0.5) + 1]
        
        # Group by type to reduce the number of comparisons
        assets_by_type = self._group_by_type(all_assets)
        
        for asset_type, type_assets in assets_by_type.items():
            # Hostname fuzzy matching
            hostname_matches = self._match_by_hostname(
                type_assets, context.confidence_threshold
            )
            matches.extend(hostname_matches)
            
            # Subnet matching
            if self._subnet_match_enabled:
                subnet_matches = self._match_by_subnet(
                    type_assets, context.confidence_threshold
                )
                matches.extend(subnet_matches)
            
            # Service matching
            if self._service_match_enabled:
                service_matches = self._match_by_services(
                    type_assets, context.confidence_threshold
                )
                matches.extend(service_matches)
        
        # Remove duplicates
        unique_matches = self._deduplicate_matches(matches)
        
        # Filter low confidence matches
        filtered_matches = [
            m for m in unique_matches 
            if m.confidence.value >= context.confidence_threshold
        ]
        
        duration = (datetime.utcnow() - start_time).total_seconds() * 1000
        
        return CorrelationResult(
            success=True,
            action=CorrelationAction.LINK if filtered_matches else CorrelationAction.IGNORE,
            message=f"Found {len(filtered_matches)} fuzzy matches",
            matches=filtered_matches,
            duration_ms=duration
        )
    
    def _group_by_type(self, assets: List[Asset]) -> Dict[str, List[Asset]]:
        groups = {}
        for asset in assets:
            asset_type = asset.asset_type.value if asset.asset_type else "unknown"
            if asset_type not in groups:
                groups[asset_type] = []
            groups[asset_type].append(asset)
        return groups
    
    def _match_by_hostname(
        self,
        assets: List[Asset],
        threshold: float
    ) -> List[CorrelationMatch]:
        matches = []
        
        # Extract assets with hostname
        assets_with_hostname = [
            a for a in assets 
            if a.hostname and len(a.hostname) > 2
        ]
        
        if len(assets_with_hostname) < 2:
            return matches
        
        # Build a list of hostnames
        hostnames = [(a, a.hostname) for a in assets_with_hostname]
        
        # Pairwise comparison
        for i, (asset1, hostname1) in enumerate(hostnames):
            for asset2, hostname2 in hostnames[i+1:]:
                if asset1.id == asset2.id:
                    continue
                
                # Calculate fuzzy similarity
                similarity = self._calculate_hostname_similarity(
                    hostname1, hostname2
                )
                
                if similarity >= self._hostname_threshold:
                    confidence = MatchConfidence.from_score(similarity / 100.0)
                    
                    match = CorrelationMatch(
                        asset_id_1=asset1.id,
                        asset_id_2=asset2.id,
                        confidence=confidence,
                        score=similarity / 100.0,
                        matching_fields={
                            "hostname": (hostname1, hostname2)
                        },
                        match_reason=f"Hostname similarity: {similarity}%",
                        correlation_rules=["fuzzy_hostname_match"]
                    )
                    matches.append(match)
        
        return matches
    
    def _calculate_hostname_similarity(self, h1: str, h2: str) -> int:
        if h1 == h2:
            return 100
        
        h1_lower = h1.lower()
        h2_lower = h2.lower()
        
        # Exact match (ignoring case)
        if h1_lower == h2_lower:
            return 100
        
        # Extract base name (remove numeric suffix)
        base1 = self._extract_base_hostname(h1_lower)
        base2 = self._extract_base_hostname(h2_lower)
        
        # Base name matching
        if base1 == base2:
            # Probably the same set of servers (e.g. web-01 and web-02)
            return 85
        
        # Use thefuzz to calculate similarity
        scores = [
            fuzz.ratio(h1_lower, h2_lower),
            fuzz.partial_ratio(h1_lower, h2_lower),
            fuzz.token_sort_ratio(h1_lower, h2_lower),
        ]
        
        return max(scores)
    
    def _extract_base_hostname(self, hostname: str) -> str:
        import re
        # Remove the numbers at the end
        base = re.sub(r'-\d+$', '', hostname)
        base = re.sub(r'\d+$', '', base)
        return base.rstrip('-')
    
    def _match_by_subnet(
        self,
        assets: List[Asset],
        threshold: float
    ) -> List[CorrelationMatch]:
        matches = []
        
        # Group by subnet
        subnet_groups = {}
        
        for asset in assets:
            if not asset.primary_ip:
                continue
            
            try:
                ip = ipaddress.ip_address(asset.primary_ip)
                if isinstance(ip, ipaddress.IPv4Address):
                    # Use /24 subnet
                    network = ipaddress.ip_network(f"{asset.primary_ip}/24", strict=False)
                    subnet_key = str(network.network_address)
                    
                    if subnet_key not in subnet_groups:
                        subnet_groups[subnet_key] = []
                    subnet_groups[subnet_key].append(asset)
            except:
                continue
        
        # Find assets within the same subnet
        for subnet, subnet_assets in subnet_groups.items():
            if len(subnet_assets) < 2:
                continue
            
            # Compare assets within subnets
            for i, asset1 in enumerate(subnet_assets):
                for asset2 in subnet_assets[i+1:]:
                    # Subnet matches typically represent related assets (like the same cluster)
                    match = CorrelationMatch(
                        asset_id_1=asset1.id,
                        asset_id_2=asset2.id,
                        confidence=MatchConfidence.LOW,
                        score=0.55,
                        matching_fields={
                            "subnet": (subnet, subnet)
                        },
                        match_reason=f"Same subnet: {subnet}/24",
                        correlation_rules=["subnet_match"]
                    )
                    matches.append(match)
        
        return matches
    
    def _match_by_services(
        self,
        assets: List[Asset],
        threshold: float
    ) -> List[CorrelationMatch]:
        matches = []
        
        for i, asset1 in enumerate(assets):
            for asset2 in assets[i+1:]:
                if asset1.id == asset2.id:
                    continue
                
                # Calculate service similarity
                service_similarity = self._calculate_service_similarity(
                    asset1, asset2
                )
                
                if service_similarity >= 0.8:
                    match = CorrelationMatch(
                        asset_id_1=asset1.id,
                        asset_id_2=asset2.id,
                        confidence=MatchConfidence.MEDIUM,
                        score=service_similarity,
                        matching_fields={
                            "services": (
                                [s.service_name for s in asset1.services],
                                [s.service_name for s in asset2.services]
                            )
                        },
                        match_reason="Similar services",
                        correlation_rules=["service_similarity"]
                    )
                    matches.append(match)
        
        return matches
    
    def _calculate_service_similarity(self, asset1: Asset, asset2: Asset) -> float:
        if not asset1.services or not asset2.services:
            return 0.0
        
        services1 = {s.port for s in asset1.services}
        services2 = {s.port for s in asset2.services}
        
        if not services1 or not services2:
            return 0.0
        
        # Set intersection and union ratio (Jaccard)
        intersection = len(services1 & services2)
        union = len(services1 | services2)
        
        return intersection / union if union > 0 else 0.0
    
    def _deduplicate_matches(
        self,
        matches: List[CorrelationMatch]
    ) -> List[CorrelationMatch]:
        seen = {}
        
        for match in matches:
            key = match.to_tuple()
            if key not in seen:
                seen[key] = match
            elif match.score > seen[key].score:
                seen[key] = match
        
        return list(seen.values())
    
    def find_similar_hostnames(
        self,
        hostname: str,
        candidates: List[str],
        threshold: int = 80
    ) -> List[Tuple[str, int]]:
        results = []
        
        for candidate in candidates:
            similarity = self._calculate_hostname_similarity(hostname, candidate)
            if similarity >= threshold:
                results.append((candidate, similarity))
        
        # Sort by similarity
        results.sort(key=lambda x: x[1], reverse=True)
        
        return results
