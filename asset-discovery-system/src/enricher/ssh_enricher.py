# SSH supplementary information

import logging
import re
import socket
from typing import Dict, List, Optional, Any
from dataclasses import dataclass
from datetime import datetime

from .base import (
    BaseEnricher, EnrichmentResult, EnrichmentContext,
    EnrichmentSource, EnrichmentField, EnrichmentPriority
)
from ..repository.models import Asset, AssetType

# Try import paramiko
try:
    import paramiko
    from paramiko import SSHClient, AutoAddPolicy
    PARAMIKO_AVAILABLE = True
except ImportError:
    PARAMIKO_AVAILABLE = False
    SSHClient = None


@dataclass
class SSHConfig:
    username: str = "root"
    password: Optional[str] = None
    key_file: Optional[str] = None
    key_password: Optional[str] = None
    port: int = 22
    timeout: int = 30
    command_timeout: int = 10
    
    # List of commands to run
    commands: Dict[str, str] = None
    
    def __post_init__(self):
        if self.commands is None:
            self.commands = {
                "hostname": "hostname -f",
                "os_info": "cat /etc/os-release",
                "kernel": "uname -r",
                "arch": "uname -m",
                "cpu_info": "cat /proc/cpuinfo",
                "mem_info": "cat /proc/meminfo",
                "disk_info": "df -h",
                "network": "ip addr show",
                "routes": "ip route",
                "listening_ports": "ss -tlnp || netstat -tlnp",
                "processes": "ps aux",
                "users": "cat /etc/passwd",
                "packages": "dpkg -l 2>/dev/null || rpm -qa 2>/dev/null || pacman -Q 2>/dev/null",
                "docker": "docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}' 2>/dev/null || echo 'N/A'",
            }


class SSHEnricher(BaseEnricher):
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        super().__init__(config)
        self.ssh_config = self._parse_config(config or {})
        self.logger = logging.getLogger(__name__)
        self._client: Optional[Any] = None
        
        if not PARAMIKO_AVAILABLE:
            self.logger.warning("paramiko not installed. SSH enrichment disabled.")
            self._enabled = False
    
    @property
    def source(self) -> EnrichmentSource:
        return EnrichmentSource.SSH
    
    @property
    def name(self) -> str:
        return "SSHEnricher"
    
    def _parse_config(self, config: Dict[str, Any]) -> SSHConfig:
        return SSHConfig(
            username=config.get("username", "root"),
            password=config.get("password"),
            key_file=config.get("key_file"),
            key_password=config.get("key_password"),
            port=config.get("port", 22),
            timeout=config.get("timeout", 30),
            command_timeout=config.get("command_timeout", 10),
            commands=config.get("commands")
        )
    
    def validate_config(self) -> bool:
        if not PARAMIKO_AVAILABLE:
            return False
        
        if not self.ssh_config.username:
            self.logger.error("SSH username required")
            return False
        
        if not self.ssh_config.password and not self.ssh_config.key_file:
            self.logger.error("SSH password or key_file required")
            return False
        
        return True
    
    def can_enrich(self, context: EnrichmentContext) -> bool:
        if not self.enabled or not PARAMIKO_AVAILABLE:
            return False
        
        target_ip = (
            context.target_ip or 
            (context.target_asset and context.target_asset.primary_ip)
        )
        
        if not target_ip:
            return False
        
        # 22 Is it open?
        return self._is_port_open(target_ip, self.ssh_config.port)
    
    def _is_port_open(self, ip: str, port: int) -> bool:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            result = sock.connect_ex((ip, port))
            sock.close()
            return result == 0
        except:
            return False
    
    def enrich(self, context: EnrichmentContext) -> EnrichmentResult:
        if not self.can_enrich(context):
            return self._create_failure_result("SSH not available or target not reachable")
        
        target_ip = (
            context.target_ip or 
            (context.target_asset and context.target_asset.primary_ip)
        )
        
        start_time = datetime.utcnow()
        
        try:
            # Connect
            if not self._connect(target_ip):
                return self._create_failure_result("Failed to establish SSH connection")
            
            # Collect local information
            system_info = self._collect_system_info()
            
            # Assembly result
            asset_id = context.target_asset.id if context.target_asset else target_ip
            result = self._build_result(asset_id, system_info)
            
            duration = (datetime.utcnow() - start_time).total_seconds() * 1000
            result.duration_ms = duration
            
            return result
            
        except Exception as e:
            self.logger.error(f"SSH enrichment error: {e}")
            return self._create_failure_result(str(e))
        finally:
            self._disconnect()
    
    def _connect(self, ip: str) -> bool:
        try:
            self._client = SSHClient()
            self._client.set_missing_host_key_policy(AutoAddPolicy())
            
            connect_kwargs = {
                "hostname": ip,
                "port": self.ssh_config.port,
                "username": self.ssh_config.username,
                "timeout": self.ssh_config.timeout,
                "look_for_keys": False,
            }
            
            # Priority key login
            if self.ssh_config.key_file:
                connect_kwargs["key_filename"] = self.ssh_config.key_file
                if self.ssh_config.key_password:
                    connect_kwargs["passphrase"] = self.ssh_config.key_password
            elif self.ssh_config.password:
                connect_kwargs["password"] = self.ssh_config.password
            
            self._client.connect(**connect_kwargs)
            self.logger.debug(f"SSH connected to {ip}")
            return True
            
        except Exception as e:
            self.logger.error(f"SSH connection error: {e}")
            return False
    
    def _disconnect(self):
        if self._client:
            try:
                self._client.close()
            except:
                pass
            finally:
                self._client = None
    
    def _execute_command(self, command: str) -> str:
        if not self._client:
            return ""
        
        try:
            stdin, stdout, stderr = self._client.exec_command(
                command,
                timeout=self.ssh_config.command_timeout
            )
            return stdout.read().decode("utf-8", errors="ignore").strip()
        except Exception as e:
            self.logger.debug(f"Command failed '{command}': {e}")
            return ""
    
    def _collect_system_info(self) -> Dict[str, Any]:
        info = {}
        
        for key, command in self.ssh_config.commands.items():
            try:
                output = self._execute_command(command)
                if output and output != "N/A":
                    info[key] = output
            except Exception as e:
                self.logger.debug(f"Failed to collect {key}: {e}")
        
        return info
    
    def _build_result(
        self,
        asset_id: str,
        system_info: Dict[str, Any]
    ) -> EnrichmentResult:
        result = self._create_success_result("SSH data collected successfully")
        fields = []
        
        # Resolve hostname
        if "hostname" in system_info:
            hostname = system_info["hostname"].strip()
            fields.append(EnrichmentField(
                name="hostname",
                value=hostname,
                source=self.source,
                confidence=1.0,
                priority=EnrichmentPriority.HIGH
            ))
        
        # parsing system
        if "os_info" in system_info:
            os_data = self._parse_os_release(system_info["os_info"])
            
            if os_data.get("name"):
                fields.append(EnrichmentField(
                    name="os_name",
                    value=os_data["name"],
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.HIGH
                ))
            
            if os_data.get("version"):
                fields.append(EnrichmentField(
                    name="os_version",
                    value=os_data["version"],
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.HIGH
                ))
            
            if os_data.get("id"):
                fields.append(EnrichmentField(
                    name="os_id",
                    value=os_data["id"],
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.LOW
                ))
        
        # Kernel version
        if "kernel" in system_info:
            fields.append(EnrichmentField(
                name="kernel_version",
                value=system_info["kernel"].strip(),
                source=self.source,
                confidence=1.0,
                priority=EnrichmentPriority.MEDIUM
            ))
        
        # Architecture
        if "arch" in system_info:
            fields.append(EnrichmentField(
                name="architecture",
                value=system_info["arch"].strip(),
                source=self.source,
                confidence=1.0,
                priority=EnrichmentPriority.MEDIUM
            ))
        
        # CPU
        if "cpu_info" in system_info:
            cpu_data = self._parse_cpu_info(system_info["cpu_info"])
            
            if cpu_data.get("model"):
                fields.append(EnrichmentField(
                    name="cpu_model",
                    value=cpu_data["model"],
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.MEDIUM
                ))
            
            if cpu_data.get("cores"):
                fields.append(EnrichmentField(
                    name="cpu_cores",
                    value=cpu_data["cores"],
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.HIGH
                ))
            
            if cpu_data.get("threads"):
                fields.append(EnrichmentField(
                    name="cpu_threads",
                    value=cpu_data["threads"],
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.MEDIUM
                ))
        
        # Memory
        if "mem_info" in system_info:
            mem_data = self._parse_mem_info(system_info["mem_info"])
            
            if mem_data.get("total_mb"):
                fields.append(EnrichmentField(
                    name="memory_mb",
                    value=mem_data["total_mb"],
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.HIGH
                ))
                
                # Give me another GB number
                fields.append(EnrichmentField(
                    name="memory_gb",
                    value=round(mem_data["total_mb"] / 1024, 2),
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.HIGH
                ))
            
            if mem_data.get("free_mb"):
                fields.append(EnrichmentField(
                    name="memory_free_mb",
                    value=mem_data["free_mb"],
                    source=self.source,
                    confidence=0.9,
                    priority=EnrichmentPriority.LOW
                ))
        
        # disk
        if "disk_info" in system_info:
            disk_data = self._parse_disk_info(system_info["disk_info"])
            
            if disk_data:
                fields.append(EnrichmentField(
                    name="disk_info",
                    value=disk_data,
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.MEDIUM
                ))
                
                # Calculate the total capacity
                total_size = sum(
                    d.get("size_gb", 0) for d in disk_data 
                    if d.get("filesystem") not in ("tmpfs", "devtmpfs")
                )
                if total_size > 0:
                    fields.append(EnrichmentField(
                        name="disk_total_gb",
                        value=round(total_size, 2),
                        source=self.source,
                        confidence=0.9,
                        priority=EnrichmentPriority.MEDIUM
                    ))
        
        # network
        if "network" in system_info:
            network_data = self._parse_network_info(system_info["network"])
            
            if network_data.get("interfaces"):
                fields.append(EnrichmentField(
                    name="network_interfaces",
                    value=network_data["interfaces"],
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.HIGH
                ))
            
            if network_data.get("mac_addresses"):
                fields.append(EnrichmentField(
                    name="mac_addresses",
                    value=network_data["mac_addresses"],
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.HIGH
                ))
            
            if network_data.get("ip_addresses"):
                fields.append(EnrichmentField(
                    name="all_ip_addresses",
                    value=network_data["ip_addresses"],
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.HIGH
                ))
        
        # listening port
        if "listening_ports" in system_info:
            ports = self._parse_listening_ports(system_info["listening_ports"])
            if ports:
                fields.append(EnrichmentField(
                    name="listening_ports",
                    value=ports,
                    source=self.source,
                    confidence=0.9,
                    priority=EnrichmentPriority.MEDIUM
                ))
        
        # container list
        if "docker" in system_info and system_info["docker"] != "N/A":
            containers = self._parse_docker_containers(system_info["docker"])
            if containers:
                fields.append(EnrichmentField(
                    name="docker_containers",
                    value=containers,
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.MEDIUM
                ))
                
                fields.append(EnrichmentField(
                    name="has_docker",
                    value=True,
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.LOW
                ))
        
        # packed bag
        if "packages" in system_info:
            packages = self._parse_packages(system_info["packages"])
            if packages:
                fields.append(EnrichmentField(
                    name="installed_packages",
                    value=packages[:100],  # Limit count
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.LOW
                ))
                
                fields.append(EnrichmentField(
                    name="package_count",
                    value=len(packages),
                    source=self.source,
                    confidence=1.0,
                    priority=EnrichmentPriority.LOW
                ))
        
        # All fields are inserted into the result
        for field in fields:
            result.add_field(asset_id, field)
        
        return result
    
    def _parse_os_release(self, content: str) -> Dict[str, str]:
        os_data = {}
        
        for line in content.split("\n"):
            if "=" in line:
                key, value = line.split("=", 1)
                # remove quotes
                value = value.strip('"\'')
                if key == "PRETTY_NAME":
                    os_data["name"] = value
                elif key == "VERSION_ID":
                    os_data["version"] = value
                elif key == "ID":
                    os_data["id"] = value
                elif key == "NAME" and "name" not in os_data:
                    os_data["name"] = value
        
        return os_data
    
    def _parse_cpu_info(self, content: str) -> Dict[str, Any]:
        cpu_data = {}
        
        # Physical core number
        physical_ids = set()
        core_ids = set()
        model_name = None
        
        for line in content.split("\n"):
            if line.startswith("physical id"):
                physical_ids.add(line.split(":")[1].strip())
            elif line.startswith("core id"):
                core_ids.add(line.split(":")[1].strip())
            elif line.startswith("model name") and model_name is None:
                model_name = line.split(":", 1)[1].strip()
            elif line.startswith("processor"):
                pass  # Logical processor count
        
        cpu_data["model"] = model_name
        cpu_data["physical_cpus"] = len(physical_ids) if physical_ids else 1
        cpu_data["cores_per_cpu"] = len(core_ids) if core_ids else 1
        cpu_data["cores"] = cpu_data["physical_cpus"] * cpu_data["cores_per_cpu"]
        
        # Logical core/thread
        threads = len([l for l in content.split("\n") if l.startswith("processor")])
        cpu_data["threads"] = threads if threads > 0 else cpu_data["cores"]
        
        return cpu_data
    
    def _parse_mem_info(self, content: str) -> Dict[str, int]:
        mem_data = {}
        
        for line in content.split("\n"):
            if line.startswith("MemTotal:"):
                # kB to MB
                kb = int(line.split()[1])
                mem_data["total_mb"] = kb // 1024
            elif line.startswith("MemFree:"):
                kb = int(line.split()[1])
                mem_data["free_mb"] = kb // 1024
            elif line.startswith("MemAvailable:"):
                kb = int(line.split()[1])
                mem_data["available_mb"] = kb // 1024
        
        return mem_data
    
    def _parse_disk_info(self, content: str) -> List[Dict[str, Any]]:
        disks = []
        
        lines = content.split("\n")
        if len(lines) < 2:
            return disks
        
        # Header skipped
        for line in lines[1:]:
            parts = line.split()
            if len(parts) >= 6:
                filesystem = parts[0]
                size = parts[1]
                used = parts[2]
                available = parts[3]
                use_percent = parts[4]
                mountpoint = parts[5]
                
                # Capacity conversion
                size_gb = self._parse_size(size)
                
                disks.append({
                    "filesystem": filesystem,
                    "size": size,
                    "size_gb": size_gb,
                    "used": used,
                    "available": available,
                    "use_percent": use_percent,
                    "mountpoint": mountpoint
                })
        
        return disks
    
    def _parse_size(self, size_str: str) -> float:
        size_str = size_str.upper()
        multipliers = {
            "T": 1024,
            "G": 1,
            "M": 1/1024,
            "K": 1/(1024*1024),
        }
        
        for suffix, mult in multipliers.items():
            if suffix in size_str:
                try:
                    num = float(size_str.rstrip(suffix + "B"))
                    return num * mult
                except:
                    return 0
        
        return 0
    
    def _parse_network_info(self, content: str) -> Dict[str, Any]:
        network_data = {
            "interfaces": [],
            "mac_addresses": [],
            "ip_addresses": []
        }
        
        current_iface = None
        
        for line in content.split("\n"):
            line = line.strip()
            
            # New network card
            if ": " in line and not line.startswith("inet"):
                match = re.match(r"\d+: ([^:@]+)", line)
                if match:
                    current_iface = {
                        "name": match.group(1).strip(),
                        "mac": None,
                        "ips": []
                    }
                    network_data["interfaces"].append(current_iface)
            
            # MAC
            elif "link/ether" in line and current_iface:
                parts = line.split()
                if len(parts) >= 2:
                    mac = parts[1]
                    current_iface["mac"] = mac
                    if mac not in network_data["mac_addresses"]:
                        network_data["mac_addresses"].append(mac)
            
            # IP
            elif line.startswith("inet ") and current_iface:
                parts = line.split()
                if len(parts) >= 2:
                    ip_with_mask = parts[1]
                    ip = ip_with_mask.split("/")[0]
                    current_iface["ips"].append(ip_with_mask)
                    if ip not in network_data["ip_addresses"]:
                        network_data["ip_addresses"].append(ip)
        
        return network_data
    
    def _parse_listening_ports(self, content: str) -> List[Dict[str, Any]]:
        ports = []
        
        for line in content.split("\n"):
            # header skip s
            if "Local Address" in line or "State" in line or not line.strip():
                continue
            
            parts = line.split()
            if len(parts) >= 4:
                # netstat format
                proto = parts[0] if not parts[0].isdigit() else "tcp"
                local_addr = parts[3] if not parts[0].isdigit() else parts[3]
                state = parts[5] if not parts[0].isdigit() else parts[5]
                
                # cut port
                if ":" in local_addr:
                    ip, port_str = local_addr.rsplit(":", 1)
                    try:
                        port = int(port_str)
                        ports.append({
                            "port": port,
                            "protocol": proto,
                            "state": state
                        })
                    except:
                        pass
        
        # Remove duplicates
        seen = set()
        unique_ports = []
        for p in ports:
            key = (p["port"], p["protocol"])
            if key not in seen:
                seen.add(key)
                unique_ports.append(p)
        
        return unique_ports
    
    def _parse_docker_containers(self, content: str) -> List[Dict[str, str]]:
        containers = []
        
        for line in content.split("\n"):
            if "|" in line:
                parts = line.split("|")
                if len(parts) >= 3:
                    containers.append({
                        "name": parts[0],
                        "image": parts[1],
                        "status": parts[2]
                    })
        
        return containers
    
    def _parse_packages(self, content: str) -> List[str]:
        packages = []
        
        for line in content.split("\n")[:500]:  # Limit count
            line = line.strip()
            if line and not line.startswith("=") and not line.startswith("-"):
                # dpkg one line
                if line.startswith("ii "):
                    parts = line.split()
                    if len(parts) >= 2:
                        packages.append(f"{parts[1]} {parts[2] if len(parts) > 2 else ''}".strip())
                # rpm line
                elif "." in line and "-" in line:
                    packages.append(line)
                # pacman line
                elif " " in line:
                    packages.append(line)
        
        return packages
    
    def get_capabilities(self) -> List[str]:
        return [
            "hostname",
            "os_name",
            "os_version",
            "os_id",
            "kernel_version",
            "architecture",
            "cpu_model",
            "cpu_cores",
            "cpu_threads",
            "memory_mb",
            "memory_gb",
            "memory_free_mb",
            "disk_info",
            "disk_total_gb",
            "network_interfaces",
            "mac_addresses",
            "all_ip_addresses",
            "listening_ports",
            "docker_containers",
            "has_docker",
            "installed_packages",
            "package_count",
        ]
