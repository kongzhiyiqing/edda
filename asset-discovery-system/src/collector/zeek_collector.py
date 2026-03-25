# Read the log written by Zeek and dig out what can be seen in the stream into asset clues

import os
import time
import json
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional, Callable, Iterator, Any
from dataclasses import dataclass, field
from enum import Enum
from threading import Thread, Event
import glob

logger = logging.getLogger(__name__)


class ZeekLogType(str, Enum):
    CONN = "conn.log"           # connect
    DNS = "dns.log"             # DNS
    HTTP = "http.log"           # HTTP
    SSL = "ssl.log"             # TLS
    DHCP = "dhcp.log"           # DHCP
    SOFTWARE = "software.log"   # software fingerprint
    KNOWN_HOSTS = "known_hosts.log"     # Which IPs have you seen?
    KNOWN_SERVICES = "known_services.log"  # identified services
    DEVICES = "devices.log"     # Device plug-in (if available)


@dataclass
class ZeekConnRecord:
    ts: datetime
    uid: str
    id_orig_h: str      # Source IP
    id_orig_p: int      # source port
    id_resp_h: str      # Destination IP
    id_resp_p: int      # destination port
    proto: str          # protocol
    service: Optional[str] = None
    duration: Optional[float] = None
    orig_bytes: Optional[int] = None
    resp_bytes: Optional[int] = None
    conn_state: Optional[str] = None
    local_orig: Optional[bool] = None
    local_resp: Optional[bool] = None
    orig_l2_addr: Optional[str] = None    # Source MAC
    resp_l2_addr: Optional[str] = None    # Destination MAC
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ZeekConnRecord":
        return cls(
            ts=datetime.fromtimestamp(float(data.get("ts", 0))),
            uid=data.get("uid", ""),
            id_orig_h=data.get("id.orig_h", ""),
            id_orig_p=int(data.get("id.orig_p", 0)) if data.get("id.orig_p") else 0,
            id_resp_h=data.get("id.resp_h", ""),
            id_resp_p=int(data.get("id.resp_p", 0)) if data.get("id.resp_p") else 0,
            proto=data.get("proto", ""),
            service=data.get("service"),
            duration=float(data["duration"]) if data.get("duration") else None,
            orig_bytes=int(data["orig_bytes"]) if data.get("orig_bytes") else None,
            resp_bytes=int(data["resp_bytes"]) if data.get("resp_bytes") else None,
            conn_state=data.get("conn_state"),
            local_orig=data.get("local_orig") == "T" if data.get("local_orig") else None,
            local_resp=data.get("local_resp") == "T" if data.get("local_resp") else None,
            orig_l2_addr=data.get("orig_l2_addr"),
            resp_l2_addr=data.get("resp_l2_addr"),
        )


@dataclass
class ZeekDNSRecord:
    ts: datetime
    uid: str
    id_orig_h: str
    id_orig_p: int
    id_resp_h: str
    id_resp_p: int
    proto: str
    query: Optional[str] = None
    qtype: Optional[str] = None
    answers: List[str] = field(default_factory=list)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ZeekDNSRecord":
        answers = data.get("answers", [])
        if isinstance(answers, str):
            answers = answers.split(",")
        return cls(
            ts=datetime.fromtimestamp(float(data.get("ts", 0))),
            uid=data.get("uid", ""),
            id_orig_h=data.get("id.orig_h", ""),
            id_orig_p=int(data.get("id.orig_p", 0)) if data.get("id.orig_p") else 0,
            id_resp_h=data.get("id.resp_h", ""),
            id_resp_p=int(data.get("id.resp_p", 0)) if data.get("id.resp_p") else 0,
            proto=data.get("proto", ""),
            query=data.get("query"),
            qtype=data.get("qtype_name") or data.get("qtype"),
            answers=answers if answers else [],
        )


@dataclass
class ZeekHTTPRecord:
    ts: datetime
    uid: str
    id_orig_h: str
    id_orig_p: int
    id_resp_h: str
    id_resp_p: int
    method: Optional[str] = None
    host: Optional[str] = None
    uri: Optional[str] = None
    user_agent: Optional[str] = None
    status_code: Optional[int] = None
    server: Optional[str] = None
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ZeekHTTPRecord":
        return cls(
            ts=datetime.fromtimestamp(float(data.get("ts", 0))),
            uid=data.get("uid", ""),
            id_orig_h=data.get("id.orig_h", ""),
            id_orig_p=int(data.get("id.orig_p", 0)) if data.get("id.orig_p") else 0,
            id_resp_h=data.get("id.resp_h", ""),
            id_resp_p=int(data.get("id.resp_p", 0)) if data.get("id.resp_p") else 0,
            method=data.get("method"),
            host=data.get("host"),
            uri=data.get("uri"),
            user_agent=data.get("user_agent"),
            status_code=int(data["status_code"]) if data.get("status_code") else None,
            server=data.get("server"),
        )


@dataclass
class ZeekSSLRecord:
    ts: datetime
    uid: str
    id_orig_h: str
    id_orig_p: int
    id_resp_h: str
    id_resp_p: int
    version: Optional[str] = None
    cipher: Optional[str] = None
    server_name: Optional[str] = None    # SNI
    cert_subject: Optional[str] = None
    cert_issuer: Optional[str] = None
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ZeekSSLRecord":
        return cls(
            ts=datetime.fromtimestamp(float(data.get("ts", 0))),
            uid=data.get("uid", ""),
            id_orig_h=data.get("id.orig_h", ""),
            id_orig_p=int(data.get("id.orig_p", 0)) if data.get("id.orig_p") else 0,
            id_resp_h=data.get("id.resp_h", ""),
            id_resp_p=int(data.get("id.resp_p", 0)) if data.get("id.resp_p") else 0,
            version=data.get("version"),
            cipher=data.get("cipher"),
            server_name=data.get("server_name"),
            cert_subject=data.get("cert_subject"),
            cert_issuer=data.get("cert_issuer"),
        )


@dataclass
class ZeekKnownHostRecord:
    ts: datetime
    host: str
    mac: Optional[str] = None
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ZeekKnownHostRecord":
        return cls(
            ts=datetime.fromtimestamp(float(data.get("ts", 0))),
            host=data.get("host", ""),
            mac=data.get("mac"),
        )


@dataclass
class ZeekKnownServiceRecord:
    ts: datetime
    host: str
    port_num: int
    port_proto: str
    service: List[str] = field(default_factory=list)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ZeekKnownServiceRecord":
        services = data.get("service", [])
        if isinstance(services, str):
            services = [s.strip() for s in services.split(",")]
        return cls(
            ts=datetime.fromtimestamp(float(data.get("ts", 0))),
            host=data.get("host", ""),
            port_num=int(data.get("port_num", 0)),
            port_proto=data.get("port_proto", ""),
            service=services if services else [],
        )


class ZeekLogParser:
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
    
    def parse_file(self, file_path: str) -> Iterator[Dict[str, Any]]:
        path = Path(file_path)
        if not path.exists():
            self.logger.error(f"Log file not found: {file_path}")
            return
        
        # See if this file is JSON or TSV
        is_json = self._detect_format(file_path)
        
        if is_json:
            yield from self._parse_json(file_path)
        else:
            yield from self._parse_tsv(file_path)
    
    def _detect_format(self, file_path: str) -> bool:
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                first_line = f.readline().strip()
                # In JSON mode, # starts with a comment line
                if first_line.startswith('#'):
                    return False
                # When JSON is parsed
                json.loads(first_line)
                return True
        except (json.JSONDecodeError, UnicodeDecodeError):
            return False
        except Exception as e:
            self.logger.warning(f"Format detection error: {e}")
            return False
    
    def _parse_tsv(self, file_path: str) -> Iterator[Dict[str, Any]]:
        with open(file_path, 'r', encoding='utf-8') as f:
            # Header
            fields = []
            types = []
            
            for line in f:
                line = line.strip()
                if not line:
                    continue
                
                # # in TSV is a Zeek comment
                if line.startswith('#'):
                    parts = line.split('\t')
                    if len(parts) >= 2:
                        directive = parts[0]
                        if directive == '#fields':
                            fields = parts[1:]
                        elif directive == '#types':
                            types = parts[1:]
                    continue
                
                # data row
                if fields:
                    values = line.split('\t')
                    record = {}
                    for i, field in enumerate(fields):
                        if i < len(values):
                            record[field] = self._convert_type(values[i], types[i] if i < len(types) else 'string')
                        else:
                            record[field] = None
                    yield record
    
    def _parse_json(self, file_path: str) -> Iterator[Dict[str, Any]]:
        with open(file_path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as e:
                    self.logger.warning(f"JSON parse error: {e}")
                    continue
    
    def _convert_type(self, value: str, type_name: str) -> Any:
        if value == "-" or value == "(empty)":
            return None
        
        type_converters = {
            'time': lambda x: datetime.fromtimestamp(float(x)),
            'count': lambda x: int(x) if x.isdigit() else None,
            'int': lambda x: int(x) if x.lstrip('-').isdigit() else None,
            'double': lambda x: float(x) if self._is_float(x) else None,
            'interval': lambda x: float(x) if self._is_float(x) else None,
            'bool': lambda x: x == "T",
            'string': lambda x: x,
            'addr': lambda x: x,
            'port': lambda x: int(x) if x.isdigit() else None,
            'set[string]': lambda x: [s.strip() for s in x.split(",")] if x else [],
            'vector[string]': lambda x: [s.strip() for s in x.split(",")] if x else [],
        }
        
        converter = type_converters.get(type_name, lambda x: x)
        try:
            return converter(value)
        except (ValueError, TypeError):
            return value
    
    def _is_float(self, s: str) -> bool:
        try:
            float(s)
            return True
        except ValueError:
            return False


class ZeekCollector:
    
    def __init__(
        self,
        log_path: str = "./data/logs/zeek",
        scan_interval: int = 5,
    ):
        self.log_path = Path(log_path)
        self.scan_interval = scan_interval
        self.parser = ZeekLogParser()
        self.handlers: List[Callable[[str, Dict[str, Any]], None]] = []
        self._stop_event = Event()
        self._monitor_thread: Optional[Thread] = None
        self._file_positions: Dict[str, int] = {}  # Track file read position
        self.logger = logging.getLogger(__name__)
        
        # Make sure the log directory exists
        self.log_path.mkdir(parents=True, exist_ok=True)
    
    def register_handler(self, handler: Callable[[str, Dict[str, Any]], None]):
        self.handlers.append(handler)
        self.logger.info(f"Handler registered: {handler.__name__}")
    
    def start(self):
        if self._monitor_thread and self._monitor_thread.is_alive():
            self.logger.warning("Collector already running")
            return
        
        self._stop_event.clear()
        self._monitor_thread = Thread(target=self._monitor_loop, daemon=True)
        self._monitor_thread.start()
        self.logger.info(f"Zeek collector started, monitoring: {self.log_path}")
    
    def stop(self):
        self._stop_event.set()
        if self._monitor_thread:
            self._monitor_thread.join(timeout=5)
        self.logger.info("Zeek collector stopped")
    
    def _monitor_loop(self):
        while not self._stop_event.is_set():
            try:
                self._scan_logs()
            except Exception as e:
                self.logger.error(f"Scan error: {e}")
            
            # Wait for next scan
            self._stop_event.wait(self.scan_interval)
    
    def _scan_logs(self):
        # Find all log files
        log_files = []
        for log_type in ZeekLogType:
            pattern = str(self.log_path / f"*{log_type.value}*")
            log_files.extend(glob.glob(pattern))
        
        for file_path in log_files:
            self._process_file(file_path)
    
    def _process_file(self, file_path: str):
        try:
            current_size = os.path.getsize(file_path)
            last_position = self._file_positions.get(file_path, 0)
            
            # Truncated or rotated, the pointer returns to zero
            if current_size < last_position:
                last_position = 0
            
            # There is a new tail
            if current_size > last_position:
                self._read_new_lines(file_path, last_position)
                self._file_positions[file_path] = current_size
                
        except OSError as e:
            self.logger.warning(f"Cannot access file {file_path}: {e}")
    
    def _read_new_lines(self, file_path: str, start_position: int):
        log_type = self._detect_log_type(file_path)
        
        with open(file_path, 'r', encoding='utf-8') as f:
            f.seek(start_position)
            
            # Don’t read half a line yet
            if start_position > 0:
                f.readline()
            
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                
                try:
                    # Parse a line
                    if self._is_json_line(line):
                        record = json.loads(line)
                    else:
                        # TSV must be split by column
                        continue
                    
                    # assigned to the corresponding callback
                    self._dispatch_record(log_type, record)
                    
                except json.JSONDecodeError:
                    self.logger.warning(f"JSON parse error in {file_path}")
                except Exception as e:
                    self.logger.error(f"Error processing line: {e}")
    
    def _detect_log_type(self, file_path: str) -> str:
        filename = Path(file_path).name.lower()
        
        for log_type in ZeekLogType:
            if log_type.value in filename:
                return log_type.value
        
        return "unknown"
    
    def _is_json_line(self, line: str) -> bool:
        return line.startswith('{')
    
    def _dispatch_record(self, log_type: str, record: Dict[str, Any]):
        for handler in self.handlers:
            try:
                handler(log_type, record)
            except Exception as e:
                self.logger.error(f"Handler error: {e}")
    
    def process_historical_logs(self) -> Iterator[Dict[str, Any]]:
        for log_type in ZeekLogType:
            pattern = str(self.log_path / f"*{log_type.value}*")
            files = glob.glob(pattern)
            
            for file_path in files:
                self.logger.info(f"Processing historical log: {file_path}")
                
                for record in self.parser.parse_file(file_path):
                    yield {
                        "log_type": log_type.value,
                        "source_file": file_path,
                        "record": record,
                    }
    
    def parse_specific_log(
        self,
        log_type: ZeekLogType,
        record_class: type
    ) -> List[Any]:
        pattern = str(self.log_path / f"*{log_type.value}*")
        files = glob.glob(pattern)
        records = []
        
        for file_path in files:
            for data in self.parser.parse_file(file_path):
                try:
                    record = record_class.from_dict(data)
                    records.append(record)
                except Exception as e:
                    self.logger.warning(f"Failed to parse record: {e}")
        
        return records
    
    def get_statistics(self) -> Dict[str, Any]:
        return {
            "log_path": str(self.log_path),
            "scan_interval": self.scan_interval,
            "is_running": self._monitor_thread is not None and self._monitor_thread.is_alive(),
            "monitored_files": len(self._file_positions),
            "file_positions": self._file_positions.copy(),
            "handler_count": len(self.handlers),
        }
