# Discover tasks: mock a set of task states in memory for demonstration purposes

import logging
import uuid
import random
from datetime import datetime
from typing import Dict, List, Optional
from enum import Enum

from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, WebSocket

from ..schemas import DiscoveryTask, DiscoveryResult, APIResponse
from ..dependencies import get_asset_service, db_connection
from ...repository.models import Asset, AssetType, NetworkInterface, ServicePort

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/discovery", tags=["Discovery"])

# In-memory task storage (actually Redis or database should be used)
tasks: Dict[str, DiscoveryTask] = {}


class TaskStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@router.post(
    "/tasks",
    response_model=DiscoveryTask,
    summary="开个发现任务",
)
async def create_discovery_task(
    task_type: str,
    params: Optional[Dict] = None,
    background_tasks: BackgroundTasks = None
):
    # zeek/snmp/ssh/vmware/correlate is written in the mock below
    try:
        task_id = str(uuid.uuid4())
        
        task = DiscoveryTask(
            task_id=task_id,
            task_type=task_type,
            status=TaskStatus.PENDING,
            params=params or {},
            created_at=datetime.utcnow(),
            progress=0.0
        )
        
        tasks[task_id] = task
        
        # Perform tasks in the background
        if background_tasks:
            background_tasks.add_task(execute_discovery_task, task_id)
        
        logger.info(f"Discovery task created: {task_id} ({task_type})")
        return task
        
    except Exception as e:
        logger.error(f"Error creating task: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get(
    "/tasks",
    response_model=List[DiscoveryTask],
    summary="任务列表",
)
async def list_discovery_tasks(
    status: Optional[str] = None,
    task_type: Optional[str] = None
):
    try:
        task_list = list(tasks.values())
        
        # filter
        if status:
            task_list = [t for t in task_list if t.status == status]
        if task_type:
            task_list = [t for t in task_list if t.task_type == task_type]
        
        # Sort by creation time
        task_list.sort(key=lambda x: x.created_at, reverse=True)
        
        return task_list
        
    except Exception as e:
        logger.error(f"Error listing tasks: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get(
    "/tasks/{task_id}",
    response_model=DiscoveryTask,
    summary="单个任务状态",
)
async def get_discovery_task(task_id: str):
    task = tasks.get(task_id)
    
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    
    return task


@router.get(
    "/tasks/{task_id}/result",
    response_model=DiscoveryResult,
    summary="跑完才能拿结果",
)
async def get_discovery_result(task_id: str):
    task = tasks.get(task_id)
    
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    
    if task.status not in [TaskStatus.COMPLETED, TaskStatus.FAILED]:
        raise HTTPException(
            status_code=400, 
            detail=f"Task not completed yet (status: {task.status})"
        )
    
    # The processing is simplified here. In fact, detailed results should be stored and returned.
    return DiscoveryResult(
        task_id=task_id,
        status=task.status,
        assets_discovered=task.params.get("assets_discovered", 0),
        assets_updated=task.params.get("assets_updated", 0),
        relationships_discovered=task.params.get("relationships_discovered", 0),
        duration_seconds=task.params.get("duration_seconds", 0),
        errors=task.params.get("errors", []),
        completed_at=task.completed_at or datetime.utcnow()
    )


@router.delete(
    "/tasks/{task_id}",
    status_code=204,
    summary="删掉任务记录",
)
async def delete_discovery_task(task_id: str):
    if task_id not in tasks:
        raise HTTPException(status_code=404, detail="Task not found")
    
    del tasks[task_id]
    return None


@router.post(
    "/tasks/{task_id}/cancel",
    response_model=APIResponse,
    summary="别跑了",
)
async def cancel_discovery_task(task_id: str):
    task = tasks.get(task_id)
    
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    
    if task.status not in [TaskStatus.PENDING, TaskStatus.RUNNING]:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot cancel task with status: {task.status}"
        )
    
    task.status = TaskStatus.CANCELLED
    task.message = "Cancelled by user"
    
    return APIResponse(
        success=True,
        message="Task cancelled successfully"
    )


# ============== WebSocket interface ==============

@router.websocket("/ws/tasks/{task_id}")
async def task_websocket(websocket: WebSocket, task_id: str):
    # Push the progress every second and close it when it’s done
    await websocket.accept()
    
    try:
        while True:
            task = tasks.get(task_id)
            
            if not task:
                await websocket.send_json({
                    "type": "error",
                    "message": "Task not found"
                })
                break
            
            # Send current progress
            await websocket.send_json({
                "type": "progress",
                "task_id": task_id,
                "status": task.status,
                "progress": task.progress,
                "message": task.message
            })
            
            # If the task completes or fails, end the connection
            if task.status in [TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.CANCELLED]:
                await websocket.send_json({
                    "type": "complete",
                    "task_id": task_id,
                    "status": task.status
                })
                break
            
            # wait a short time
            import asyncio
            await asyncio.sleep(1)
            
    except Exception as e:
        logger.error(f"WebSocket error: {e}")
    finally:
        await websocket.close()


# ============== Background task execution ==============

async def execute_discovery_task(task_id: str):
    # Sleep for a few seconds in the background + stuff fake data into the library, and replace the real environment with real calls
    task = tasks.get(task_id)
    if not task:
        return
    
    try:
        task.status = TaskStatus.RUNNING
        task.started_at = datetime.utcnow()
        task.progress = 0.1
        task.message = "Initializing..."
        
        # mock execution process
        import asyncio
        
        if task.task_type == "zeek":
            await _execute_zeek_task(task)
        elif task.task_type == "snmp":
            await _execute_snmp_task(task)
        elif task.task_type == "ssh":
            await _execute_ssh_task(task)
        elif task.task_type == "vmware":
            await _execute_vmware_task(task)
        elif task.task_type == "correlate":
            await _execute_correlate_task(task)
        else:
            raise ValueError(f"Unknown task type: {task.task_type}")
        
        task.status = TaskStatus.COMPLETED
        task.progress = 1.0
        task.completed_at = datetime.utcnow()
        task.message = "Task completed successfully"
        
    except Exception as e:
        logger.error(f"Task {task_id} failed: {e}")
        task.status = TaskStatus.FAILED
        task.message = str(e)
        task.params["errors"] = [str(e)]
        task.completed_at = datetime.utcnow()


async def _execute_zeek_task(task: DiscoveryTask):
    import asyncio
    from datetime import datetime
    
    # Get database connection
    db = db_connection.get_client()
    
    # Assets discovered by mock
    discovered_assets = []
    asset_types = [AssetType.SERVER, AssetType.NETWORK_DEVICE, AssetType.ENDPOINT]
    now = datetime.utcnow()
    
    for i in range(10):
        await asyncio.sleep(0.5)
        task.progress = 0.1 + (i / 10) * 0.8
        task.message = f"Processing Zeek logs... ({i+1}/10)"
        
        # Create some mock assets
        if i % 3 == 0:  # Create an asset every 3 steps
            asset = Asset(
                id=str(uuid.uuid4()),
                name=f"discovered-host-{i}",
                hostname=f"host-{i}.local",
                asset_type=random.choice(asset_types),
                primary_ip=f"192.168.1.{10 + i}",
                primary_mac=f"00:11:22:33:44:{i:02x}",
                discovery_method="passive_traffic",
                discovery_source="zeek_logs",
                status="active",
                confidence_score=0.85,
                first_seen=now,
                last_seen=now
            )
            # Add network interface
            asset.network_interfaces.append(NetworkInterface(
                ip_address=asset.primary_ip,
                mac_address=asset.primary_mac,
                is_primary=True
            ))
            # Add service
            if random.random() > 0.5:
                asset.services.append(ServicePort(
                    port=80,
                    protocol="tcp",
                    service_name="http"
                ))
            
            db.create_asset(asset)
            discovered_assets.append(asset.id)
    
    # Record results
    task.params["assets_discovered"] = len(discovered_assets)
    task.params["assets_updated"] = 3
    task.params["duration_seconds"] = 5.0
    task.params["discovered_asset_ids"] = discovered_assets


async def _execute_snmp_task(task: DiscoveryTask):
    import asyncio
    from datetime import datetime
    
    db = db_connection.get_client()
    target = task.params.get("target_ip", "192.168.1.1")
    now = datetime.utcnow()
    
    for i in range(5):
        await asyncio.sleep(0.3)
        task.progress = 0.1 + (i / 5) * 0.8
        task.message = f"Scanning {target}..."
    
    # Create discovered assets (network devices)
    asset = Asset(
        id=str(uuid.uuid4()),
        name=f"snmp-device-{target}",
        hostname=f"device-{target.replace('.', '-')}.local",
        asset_type=AssetType.NETWORK_DEVICE,
        primary_ip=target,
        primary_mac=f"00:22:33:44:55:{random.randint(10, 99):02x}",
        discovery_method="active_scan",
        discovery_source=f"snmp_scan_{target}",
        status="active",
        confidence_score=0.90,
        operating_system="Network OS",
        first_seen=now,
        last_seen=now
    )
    asset.network_interfaces.append(NetworkInterface(
        ip_address=target,
        mac_address=asset.primary_mac,
        is_primary=True
    ))
    asset.services.append(ServicePort(port=161, protocol="udp", service_name="snmp"))
    
    db.create_asset(asset)
    
    task.params["assets_discovered"] = 1
    task.params["duration_seconds"] = 1.5
    task.params["discovered_asset_ids"] = [asset.id]


async def _execute_ssh_task(task: DiscoveryTask):
    import asyncio
    from datetime import datetime
    
    db = db_connection.get_client()
    target = task.params.get("target_ip", "192.168.1.10")
    now = datetime.utcnow()
    
    for i in range(8):
        await asyncio.sleep(0.4)
        task.progress = 0.1 + (i / 8) * 0.8
        task.message = "Connecting via SSH..."
    
    # Create discovered assets (server)
    asset = Asset(
        id=str(uuid.uuid4()),
        name=f"ssh-server-{target}",
        hostname=f"server-{target.replace('.', '-')}.local",
        asset_type=AssetType.SERVER,
        primary_ip=target,
        primary_mac=f"00:33:44:55:66:{random.randint(10, 99):02x}",
        discovery_method="active_scan",
        discovery_source=f"ssh_scan_{target}",
        status="active",
        confidence_score=0.95,
        operating_system="Linux",
        os_version="Ubuntu 22.04",
        first_seen=now,
        last_seen=now
    )
    asset.network_interfaces.append(NetworkInterface(
        ip_address=target,
        mac_address=asset.primary_mac,
        is_primary=True
    ))
    # Common ports for SSH servers
    asset.services.extend([
        ServicePort(port=22, protocol="tcp", service_name="ssh"),
        ServicePort(port=80, protocol="tcp", service_name="http"),
        ServicePort(port=443, protocol="tcp", service_name="https")
    ])
    
    db.create_asset(asset)
    
    task.params["assets_discovered"] = 1
    task.params["assets_updated"] = 1
    task.params["duration_seconds"] = 3.2
    task.params["discovered_asset_ids"] = [asset.id]


async def _execute_vmware_task(task: DiscoveryTask):
    import asyncio
    from datetime import datetime
    
    db = db_connection.get_client()
    now = datetime.utcnow()
    
    discovered_assets = []
    
    for i in range(15):
        await asyncio.sleep(0.3)
        task.progress = 0.1 + (i / 15) * 0.8
        task.message = f"Querying vSphere... ({i+1}/15)"
        
        # Create a VM asset every 5 steps
        if i % 5 == 0 and i > 0:
            vm = Asset(
                id=str(uuid.uuid4()),
                name=f"vm-instance-{i}",
                hostname=f"vm-{i}.local",
                asset_type=AssetType.SERVER,
                primary_ip=f"10.0.0.{100 + i}",
                primary_mac=f"00:50:56:44:55:{i:02x}",
                discovery_method="api_enrichment",
                discovery_source="vsphere_api",
                status="active",
                confidence_score=0.98,
                operating_system="Windows Server" if i % 2 == 0 else "Linux",
                os_version="2019" if i % 2 == 0 else "Ubuntu 20.04",
                first_seen=now,
                last_seen=now
            )
            vm.network_interfaces.append(NetworkInterface(
                ip_address=vm.primary_ip,
                mac_address=vm.primary_mac,
                is_primary=True
            ))
            
            db.create_asset(vm)
            discovered_assets.append(vm.id)
    
    task.params["assets_discovered"] = len(discovered_assets)
    task.params["duration_seconds"] = 4.5
    task.params["discovered_asset_ids"] = discovered_assets


async def _execute_correlate_task(task: DiscoveryTask):
    import asyncio
    
    for i in range(10):
        await asyncio.sleep(0.2)
        task.progress = 0.1 + (i / 10) * 0.8
        task.message = "Analyzing asset relationships..."
    
    task.params["relationships_discovered"] = 45
    task.params["duration_seconds"] = 2.0
