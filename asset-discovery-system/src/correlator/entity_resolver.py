# Entity resolver

import logging
import hashlib
from typing import Dict, List, Optional, Set, Tuple, Any
from dataclasses import dataclass, field
from datetime import datetime
from collections import defaultdict

from .base import (
    BaseCorrelator, CorrelationResult, CorrelationContext,
    CorrelationMatch, CorrelationRule, CorrelationAction,
    MatchConfidence
)
from ..repository.models import Asset


@dataclass
class EntitySignature:
    ip_signature: Optional[str] = None
    mac_signature: Optional[str] = None
    hostname_signature: Optional[str] = None
    cert_signature: Optional[str] = None
    
    def get_non_empty_signatures(self) -> Dict[str, str]:
        return {
            k: v for k, v in {
                "ip": self.ip_signature,
                "mac": self.mac_signature,
                "hostname": self.hostname_signature,
                "cert": self.cert_signature,
            }.items() if v
        }


class EntityResolver(BaseCorrelator):
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        cfg = config or {}
        # Before super(): BaseCorrelator.__init__ calls _initialize_rules().
        self._ip_match_enabled = cfg.get("ip_match_enabled", True)
        self._mac_match_enabled = cfg.get("mac_match_enabled", True)
        self._hostname_match_enabled = cfg.get("hostname_match_enabled", True)
        self._cert_match_enabled = cfg.get("cert_match_enabled", True)
        super().__init__(config)
        self.logger = logging.getLogger(__name__)
        self._signature_cache: Dict[str, EntitySignature] = {}
    
    @property
    def name(self) -> str:
        return "EntityResolver"
    
    def _initialize_rules(self):
        # IP address match (exact match)
        if self._ip_match_enabled:
            self.add_rule(CorrelationRule(
                name="exact_ip_match",
                description="Exact IP address match",
                field="primary_ip",
                weight=1.0,
                exact_match=True,
                enabled=True
            ))
        
        # MAC address match (exact match)
        if self._mac_match_enabled:
            self.add_rule(CorrelationRule(
                name="exact_mac_match",
                description="Exact MAC address match",
                field="primary_mac",
                weight=1.0,
                exact_match=True,
                enabled=True
            ))
        
        # Hostname match (exact match)
        if self._hostname_match_enabled:
            self.add_rule(CorrelationRule(
                name="exact_hostname_match",
                description="Exact hostname match",
                field="hostname",
                weight=0.95,
                exact_match=True,
                case_sensitive=False,
                enabled=True
            ))
    
    def correlate(self, context: CorrelationContext) -> CorrelationResult:
        start_time = datetime.utcnow()
        
        matches = []
        all_assets = context.assets + context.candidate_pool
        
        # Build signature index
        signature_index = self._build_signature_index(all_assets)
        
        # Find matches
        for sig_type, sig_map in signature_index.items():
            for signature, asset_ids in sig_map.items():
                if len(asset_ids) > 1:
                    # Find assets with the same signature
                    match = self._create_signature_match(
                        asset_ids, all_assets, sig_type, signature
                    )
                    if match and match.score >= context.confidence_threshold:
                        matches.append(match)
        
        # Check IP and MAC combination (more precise match)
        ip_mac_matches = self._find_ip_mac_combination_matches(all_assets)
        matches.extend(ip_mac_matches)
        
        # Deduplication matching results
        unique_matches = self._deduplicate_matches(matches)
        
        duration = (datetime.utcnow() - start_time).total_seconds() * 1000
        
        return CorrelationResult(
            success=True,
            action=CorrelationAction.MERGE if unique_matches else CorrelationAction.IGNORE,
            message=f"Found {len(unique_matches)} entity matches",
            matches=unique_matches,
            duration_ms=duration
        )
    
    def _build_signature_index(
        self,
        assets: List[Asset]
    ) -> Dict[str, Dict[str, List[str]]]:
        index = defaultdict(lambda: defaultdict(list))
        
        for asset in assets:
            signature = self._compute_signature(asset)
            
            # IP signature
            if signature.ip_signature:
                index["ip"][signature.ip_signature].append(asset.id)
            
            # MAC signature
            if signature.mac_signature:
                index["mac"][signature.mac_signature].append(asset.id)
            
            # Host name signature
            if signature.hostname_signature:
                index["hostname"][signature.hostname_signature].append(asset.id)
            
            # certificate signature
            if signature.cert_signature:
                index["cert"][signature.cert_signature].append(asset.id)
        
        return dict(index)
    
    def _compute_signature(self, asset: Asset) -> EntitySignature:
        if asset.id in self._signature_cache:
            return self._signature_cache[asset.id]
        
        signature = EntitySignature()
        
        # IP signature (main IP and all IPs)
        if asset.primary_ip:
            signature.ip_signature = asset.primary_ip
        
        # MAC signature
        if asset.primary_mac:
            signature.mac_signature = self._normalize_mac(asset.primary_mac)
        
        # Host name signature
        if asset.hostname:
            signature.hostname_signature = asset.hostname.lower().strip()
        
        # Certificate signature (if any)
        cert_fingerprint = asset.properties.get("ssl_cert_fingerprint")
        if cert_fingerprint:
            signature.cert_signature = str(cert_fingerprint)
        
        self._signature_cache[asset.id] = signature
        return signature
    
    def _normalize_mac(self, mac: str) -> str:
        # Remove separators and convert to lowercase
        normalized = mac.lower().replace(":", "").replace("-", "").replace(".", "")
        return normalized
    
    def _create_signature_match(
        self,
        asset_ids: List[str],
        assets: List[Asset],
        sig_type: str,
        signature: str
    ) -> Optional[CorrelationMatch]:
        if len(asset_ids) < 2:
            return None
        
        # Get asset object
        asset_map = {a.id: a for a in assets}
        asset1 = asset_map.get(asset_ids[0])
        asset2 = asset_map.get(asset_ids[1])
        
        if not asset1 or not asset2:
            return None
        
        # Determine confidence
        confidence_map = {
            "mac": MatchConfidence.EXACT,
            "cert": MatchConfidence.EXACT,
            # same IP in a batch is a hard duplicate — score must pass exact_match_threshold
            "ip": MatchConfidence.EXACT,
            "hostname": MatchConfidence.HIGH,
        }
        
        confidence = confidence_map.get(sig_type, MatchConfidence.MEDIUM)
        
        # Match reason
        reason_map = {
            "mac": f"Same MAC address: {signature}",
            "cert": f"Same SSL certificate",
            "ip": f"Same IP address: {signature}",
            "hostname": f"Same hostname: {signature}",
        }
        
        return CorrelationMatch(
            asset_id_1=asset1.id,
            asset_id_2=asset2.id,
            confidence=confidence,
            score=confidence.value,
            matching_fields={sig_type: (signature, signature)},
            match_reason=reason_map.get(sig_type, f"Same {sig_type}"),
            correlation_rules=[f"exact_{sig_type}_match"]
        )
    
    def _find_ip_mac_combination_matches(
        self,
        assets: List[Asset]
    ) -> List[CorrelationMatch]:
        matches = []
        
        # Build IP+MAC combination index
        combo_map = defaultdict(list)
        
        for asset in assets:
            if asset.primary_ip and asset.primary_mac:
                combo_key = (asset.primary_ip, self._normalize_mac(asset.primary_mac))
                combo_map[combo_key].append(asset.id)
        
        # Find duplicates
        for combo, asset_ids in combo_map.items():
            if len(asset_ids) > 1:
                ip, mac = combo
                
                asset_map = {a.id: a for a in assets}
                asset1 = asset_map.get(asset_ids[0])
                asset2 = asset_map.get(asset_ids[1])
                
                if asset1 and asset2:
                    match = CorrelationMatch(
                        asset_id_1=asset1.id,
                        asset_id_2=asset2.id,
                        confidence=MatchConfidence.EXACT,
                        score=1.0,
                        matching_fields={
                            "ip": (ip, ip),
                            "mac": (mac, mac)
                        },
                        match_reason=f"Same IP+MAC combination: {ip} / {mac}",
                        correlation_rules=["ip_mac_combination"]
                    )
                    matches.append(match)
        
        return matches
    
    def _deduplicate_matches(
        self,
        matches: List[CorrelationMatch]
    ) -> List[CorrelationMatch]:
        seen = {}
        
        for match in matches:
            key = match.to_tuple()
            if key not in seen:
                seen[key] = match
            elif match.confidence.value > seen[key].confidence.value:
                seen[key] = match
        
        return list(seen.values())
    
    def resolve_entity_group(
        self,
        assets: List[Asset]
    ) -> Dict[str, List[str]]:
        context = CorrelationContext(assets=assets, candidate_pool=[])
        result = self.correlate(context)
        
        # Union search: merge the things that should be merged into one piece
        parent = {}
        
        def find(x):
            if x not in parent:
                parent[x] = x
            if parent[x] != x:
                parent[x] = find(parent[x])
            return parent[x]
        
        def union(x, y):
            px, py = find(x), find(y)
            if px != py:
                parent[px] = py
        
        # Merge matching assets
        for match in result.matches:
            if match.confidence in (MatchConfidence.EXACT, MatchConfidence.HIGH):
                union(match.asset_id_1, match.asset_id_2)
        
        # Group
        groups = defaultdict(list)
        for asset in assets:
            root = find(asset.id)
            groups[root].append(asset.id)
        
        return dict(groups)
    
    def find_duplicate_assets(
        self,
        assets: List[Asset]
    ) -> List[Tuple[Asset, Asset, MatchConfidence]]:
        context = CorrelationContext(assets=assets, candidate_pool=[])
        result = self.correlate(context)
        
        asset_map = {a.id: a for a in assets}
        duplicates = []
        
        for match in result.matches:
            asset1 = asset_map.get(match.asset_id_1)
            asset2 = asset_map.get(match.asset_id_2)
            if asset1 and asset2:
                duplicates.append((asset1, asset2, match.confidence))
        
        return duplicates
