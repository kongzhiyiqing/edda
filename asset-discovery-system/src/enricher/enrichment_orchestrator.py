# Enrich overall control

import logging
from typing import Dict, List, Optional, Any, Callable
from dataclasses import dataclass, field
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from enum import Enum

from .base import (
    BaseEnricher, EnrichmentResult, EnrichmentContext,
    EnrichmentSource, EnrichmentField, EnrichmentPriority
)
from ..repository.models import Asset


class EnrichmentStrategy(str, Enum):
    SEQUENTIAL = "sequential"    # serial
    PARALLEL = "parallel"        # parallel
    PRIORITY = "priority"        # Execution by priority


@dataclass
class EnrichmentTask:
    asset: Asset
    context: EnrichmentContext
    priority: int = 0
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def __post_init__(self):
        if not self.context.target_asset:
            self.context.target_asset = self.asset
        if not self.context.target_ip:
            self.context.target_ip = self.asset.primary_ip
        if not self.context.target_hostname:
            self.context.target_hostname = self.asset.hostname


@dataclass
class EnrichmentPlan:
    task: EnrichmentTask
    enrichers: List[BaseEnricher]
    strategy: EnrichmentStrategy
    stop_on_failure: bool = False


class EnrichmentOrchestrator:
    
    # The smaller the number, the faster it runs.
    DEFAULT_PRIORITIES = {
        EnrichmentSource.VMWARE: 1,    # VMware provides most accurate information
        EnrichmentSource.SSH: 2,       # SSH for detailed information
        EnrichmentSource.SNMP: 3,      # SNMP for network devices
        EnrichmentSource.API: 4,
        EnrichmentSource.DNS: 5,
        EnrichmentSource.WHOIS: 6,
    }
    
    def __init__(
        self,
        max_workers: int = 5,
        strategy: EnrichmentStrategy = EnrichmentStrategy.PRIORITY
    ):
        self.max_workers = max_workers
        self.strategy = strategy
        self.enrichers: Dict[EnrichmentSource, List[BaseEnricher]] = {}
        self.logger = logging.getLogger(__name__)
        
        # result callback
        self.result_handlers: List[Callable[[Asset, EnrichmentResult], None]] = []
        
        # count
        self.stats = {
            "total_enriched": 0,
            "successful": 0,
            "failed": 0,
            "by_source": {}
        }
    
    def register_enricher(
        self,
        enricher: BaseEnricher,
        priority: Optional[int] = None
    ):
        source = enricher.source
        
        if source not in self.enrichers:
            self.enrichers[source] = []
        
        self.enrichers[source].append(enricher)
        
        self.logger.info(
            f"Registered enricher: {enricher.name} ({source.value})"
        )
    
    def unregister_enricher(self, source: EnrichmentSource, name: str):
        if source in self.enrichers:
            self.enrichers[source] = [
                e for e in self.enrichers[source] 
                if e.name != name
            ]
            if not self.enrichers[source]:
                del self.enrichers[source]
    
    def register_result_handler(
        self,
        handler: Callable[[Asset, EnrichmentResult], None]
    ):
        self.result_handlers.append(handler)
    
    def enrich_asset(
        self,
        asset: Asset,
        context: Optional[EnrichmentContext] = None,
        sources: Optional[List[EnrichmentSource]] = None
    ) -> Dict[EnrichmentSource, EnrichmentResult]:
        if context is None:
            context = EnrichmentContext(target_asset=asset)
        
        task = EnrichmentTask(asset=asset, context=context)
        
        # pick enricher
        selected_enrichers = self._select_enrichers(context, sources)
        
        if not selected_enrichers:
            self.logger.debug(f"No enrichers available for {asset.primary_ip}")
            return {}
        
        # row plan
        plan = EnrichmentPlan(
            task=task,
            enrichers=selected_enrichers,
            strategy=self.strategy
        )
        
        # start running
        results = self._execute_plan(plan)
        
        # As a result, assets are added to the
        merged_asset = self._merge_results_to_asset(asset, results)
        
        # Distribute results
        for result in results.values():
            self._dispatch_result(merged_asset, result)
        
        # Update statistics
        self.stats["total_enriched"] += 1
        
        return results
    
    def enrich_batch(
        self,
        assets: List[Asset],
        context_provider: Optional[Callable[[Asset], EnrichmentContext]] = None
    ) -> Dict[str, Dict[EnrichmentSource, EnrichmentResult]]:
        results = {}
        
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            # Throw all tasks into the thread pool
            future_to_asset = {}
            for asset in assets:
                if context_provider:
                    context = context_provider(asset)
                else:
                    context = EnrichmentContext(target_asset=asset)
                
                future = executor.submit(
                    self.enrich_asset,
                    asset,
                    context
                )
                future_to_asset[future] = asset
            
            # Get results
            for future in as_completed(future_to_asset):
                asset = future_to_asset[future]
                try:
                    result = future.result()
                    results[asset.id] = result
                    self.stats["successful"] += 1
                except Exception as e:
                    self.logger.error(f"Batch enrichment error for {asset.id}: {e}")
                    results[asset.id] = {}
                    self.stats["failed"] += 1
        
        return results
    
    def _select_enrichers(
        self,
        context: EnrichmentContext,
        sources: Optional[List[EnrichmentSource]] = None
    ) -> List[BaseEnricher]:
        selected = []
        
        for source, enrichers in self.enrichers.items():
            # If source is specified, it will not be skipped.
            if sources and source not in sources:
                continue
            
            for enricher in enrichers:
                # Open or not
                if not enricher.enabled:
                    continue
                
                # can enrich
                if enricher.can_enrich(context):
                    selected.append(enricher)
        
        # Sort by priority
        selected.sort(key=lambda e: self.DEFAULT_PRIORITIES.get(e.source, 99))
        
        return selected
    
    def _execute_plan(
        self,
        plan: EnrichmentPlan
    ) -> Dict[EnrichmentSource, EnrichmentResult]:
        results = {}
        
        if plan.strategy == EnrichmentStrategy.SEQUENTIAL:
            # serial
            for enricher in plan.enrichers:
                result = self._execute_enricher(enricher, plan.task.context)
                results[enricher.source] = result
                
                if not result.success and plan.stop_on_failure:
                    break
        
        elif plan.strategy == EnrichmentStrategy.PARALLEL:
            # parallel
            with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
                future_to_enricher = {
                    executor.submit(
                        self._execute_enricher,
                        enricher,
                        plan.task.context
                    ): enricher
                    for enricher in plan.enrichers
                }
                
                for future in as_completed(future_to_enricher):
                    enricher = future_to_enricher[future]
                    try:
                        result = future.result()
                        results[enricher.source] = result
                    except Exception as e:
                        self.logger.error(f"Enrichment error: {e}")
                        results[enricher.source] = EnrichmentResult(
                            source=enricher.source,
                            success=False,
                            message=str(e)
                        )
        
        elif plan.strategy == EnrichmentStrategy.PRIORITY:
            # If you get key information with high priority, skip the low priority ones.
            for enricher in plan.enrichers:
                result = self._execute_enricher(enricher, plan.task.context)
                results[enricher.source] = result
                
                # Same as above, save time
                if result.success and self._has_critical_info(result):
                    self.logger.debug(
                        f"Critical info obtained from {enricher.name}, "
                        "skipping lower priority enrichers"
                    )
                    break
        
        return results
    
    def _execute_enricher(
        self,
        enricher: BaseEnricher,
        context: EnrichmentContext
    ) -> EnrichmentResult:
        self.logger.debug(f"Executing {enricher.name} for {context.target_ip}")
        
        try:
            result = enricher.enrich(context)
            
            # Update statistics
            source_name = enricher.source.value
            if source_name not in self.stats["by_source"]:
                self.stats["by_source"][source_name] = {"success": 0, "failed": 0}
            
            if result.success:
                self.stats["by_source"][source_name]["success"] += 1
            else:
                self.stats["by_source"][source_name]["failed"] += 1
            
            return result
            
        except Exception as e:
            self.logger.error(f"Enricher {enricher.name} failed: {e}")
            return EnrichmentResult(
                source=enricher.source,
                success=False,
                message=str(e)
            )
    
    def _has_critical_info(self, result: EnrichmentResult) -> bool:
        if not result.success:
            return False
        
        critical_fields = ["hostname", "operating_system", "cpu_cores", "memory_gb"]
        
        for asset_id, fields in result.fields.items():
            field_names = {f.name for f in fields}
            if any(cf in field_names for cf in critical_fields):
                return True
        
        return False
    
    def _merge_results_to_asset(
        self,
        asset: Asset,
        results: Dict[EnrichmentSource, EnrichmentResult]
    ) -> Asset:
        for source, result in results.items():
            if not result.success:
                continue
            
            for enricher in self.enrichers.get(source, []):
                try:
                    enricher._merge_with_asset(asset, result)
                except Exception as e:
                    self.logger.warning(f"Failed to merge result from {source}: {e}")
        
        return asset
    
    def _dispatch_result(self, asset: Asset, result: EnrichmentResult):
        for handler in self.result_handlers:
            try:
                handler(asset, result)
            except Exception as e:
                self.logger.error(f"Result handler error: {e}")
    
    def get_statistics(self) -> Dict[str, Any]:
        return {
            **self.stats,
            "registered_enrichers": {
                source.value: len(enrichers)
                for source, enrichers in self.enrichers.items()
            },
            "strategy": self.strategy.value,
            "max_workers": self.max_workers,
        }
    
    def reset_statistics(self):
        self.stats = {
            "total_enriched": 0,
            "successful": 0,
            "failed": 0,
            "by_source": {}
        }
