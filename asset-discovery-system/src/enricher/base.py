# enricher base class

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any, Callable
from datetime import datetime
from enum import Enum

from ..repository.models import Asset, AssetType


class EnrichmentSource(str, Enum):
    VMWARE = "vmware"
    AWS = "aws"
    AZURE = "azure"
    SNMP = "snmp"
    SSH = "ssh"
    API = "api"
    DNS = "dns"
    WHOIS = "whois"


class EnrichmentPriority(int, Enum):
    HIGH = 1      # Critical information (e.g., asset type, operating system)
    MEDIUM = 2    # Important information (e.g., software version, configuration)
    LOW = 3       # Additional information (e.g., tags, metadata)


@dataclass
class EnrichmentField:
    name: str                           # Field name
    value: Any                          # Field value
    source: EnrichmentSource            # Data source
    confidence: float = 1.0             # Confidence level (0-1)
    priority: EnrichmentPriority = EnrichmentPriority.MEDIUM
    timestamp: datetime = field(default_factory=datetime.utcnow)
    raw_data: Optional[Dict] = None     # Raw data (for debugging)


@dataclass
class EnrichmentResult:
    source: EnrichmentSource
    success: bool
    message: str = ""
    fields: Dict[str, List[EnrichmentField]] = field(default_factory=dict)  # asset_id -> fields
    discovered_assets: List[Asset] = field(default_factory=list)  # Newly discovered assets
    timestamp: datetime = field(default_factory=datetime.utcnow)
    duration_ms: float = 0.0
    
    def get_field_value(self, asset_id: str, field_name: str) -> Optional[Any]:
        if asset_id not in self.fields:
            return None
        
        matching_fields = [
            f for f in self.fields[asset_id]
            if f.name == field_name
        ]
        
        if not matching_fields:
            return None
        
        # The one with the highest confidence stays
        best_field = max(matching_fields, key=lambda f: f.confidence)
        return best_field.value
    
    def add_field(self, asset_id: str, field: EnrichmentField):
        if asset_id not in self.fields:
            self.fields[asset_id] = []
        self.fields[asset_id].append(field)


@dataclass
class EnrichmentContext:
    target_asset: Optional[Asset] = None
    target_ip: Optional[str] = None
    target_hostname: Optional[str] = None
    
    # Configuration
    timeout_seconds: int = 30
    retry_count: int = 3
    
    # cache
    cache: Dict[str, Any] = field(default_factory=dict)
    
    # Don’t try again from sources you’ve tried before.
    attempted_sources: List[EnrichmentSource] = field(default_factory=list)
    
    def get_cache(self, key: str) -> Optional[Any]:
        return self.cache.get(key)
    
    def set_cache(self, key: str, value: Any):
        self.cache[key] = value


class BaseEnricher(ABC):
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        self.config = config or {}
        self.logger = logging.getLogger(self.__class__.__name__)
        self._enabled = self.config.get("enabled", True)
        self._rate_limiter = None  # Optional rate limiter
    
    @property
    @abstractmethod
    def source(self) -> EnrichmentSource:
        pass
    
    @property
    @abstractmethod
    def name(self) -> str:
        pass
    
    @property
    def enabled(self) -> bool:
        return self._enabled
    
    @enabled.setter
    def enabled(self, value: bool):
        self._enabled = value
    
    @abstractmethod
    def can_enrich(self, context: EnrichmentContext) -> bool:
        pass
    
    @abstractmethod
    def enrich(self, context: EnrichmentContext) -> EnrichmentResult:
        pass
    
    def enrich_batch(
        self,
        contexts: List[EnrichmentContext]
    ) -> List[EnrichmentResult]:
        results = []
        for context in contexts:
            try:
                result = self.enrich(context)
                results.append(result)
            except Exception as e:
                self.logger.error(f"Batch enrichment error: {e}")
                results.append(EnrichmentResult(
                    source=self.source,
                    success=False,
                    message=str(e)
                ))
        return results
    
    def get_capabilities(self) -> List[str]:
        return []
    
    def validate_config(self) -> bool:
        return True
    
    def _create_success_result(
        self,
        message: str = "",
        fields: Optional[Dict[str, List[EnrichmentField]]] = None
    ) -> EnrichmentResult:
        return EnrichmentResult(
            source=self.source,
            success=True,
            message=message,
            fields=fields or {}
        )
    
    def _create_failure_result(self, message: str) -> EnrichmentResult:
        return EnrichmentResult(
            source=self.source,
            success=False,
            message=message
        )
    
    def _merge_with_asset(
        self,
        asset: Asset,
        result: EnrichmentResult
    ) -> Asset:
        if asset.id not in result.fields:
            return asset
        
        fields = result.fields[asset.id]
        
        for field in fields:
            # Fields mapped to asset properties
            self._apply_field_to_asset(asset, field)
        
        # Mark source
        asset.properties[f"enriched_by_{result.source.value}"] = datetime.utcnow().isoformat()
        asset.last_updated = datetime.utcnow()
        
        return asset
    
    def _apply_field_to_asset(self, asset: Asset, field: EnrichmentField):
        field_mapping = {
            "hostname": lambda a, v: setattr(a, "hostname", v),
            "operating_system": lambda a, v: setattr(a, "operating_system", v),
            "os_version": lambda a, v: setattr(a, "os_version", v),
            "architecture": lambda a, v: setattr(a, "architecture", v),
            "cpu_cores": lambda a, v: a.properties.update({"cpu_cores": v}),
            "memory_mb": lambda a, v: a.properties.update({"memory_mb": v}),
            "disk_gb": lambda a, v: a.properties.update({"disk_gb": v}),
            "vendor": lambda a, v: a.properties.update({"vendor": v}),
            "model": lambda a, v: a.properties.update({"model": v}),
            "serial_number": lambda a, v: a.properties.update({"serial_number": v}),
        }
        
        if field.name in field_mapping:
            try:
                field_mapping[field.name](asset, field.value)
            except Exception as e:
                self.logger.warning(f"Failed to apply field {field.name}: {e}")
        else:
            # Throw out properties you don’t recognize
            asset.properties[field.name] = field.value


class CredentialManager:
    
    def __init__(self):
        self._credentials: Dict[str, Dict[str, str]] = {}
        self.logger = logging.getLogger(__name__)
    
    def get_credential(
        self,
        service: str,
        key: str,
        default: Optional[str] = None
    ) -> Optional[str]:
        # View cache
        if service in self._credentials and key in self._credentials[service]:
            return self._credentials[service][key]
        
        # Password extraction from environment variables
        env_var = f"{service.upper()}_{key.upper()}"
        value = os.environ.get(env_var)
        
        if value:
            # Stuff cache and return
            if service not in self._credentials:
                self._credentials[service] = {}
            self._credentials[service][key] = value
            return value
        
        return default
    
    def set_credential(self, service: str, key: str, value: str):
        if service not in self._credentials:
            self._credentials[service] = {}
        self._credentials[service][key] = value
    
    def load_from_dict(self, credentials: Dict[str, Dict[str, str]]):
        self._credentials.update(credentials)


import os  # Add import for CredentialManager
