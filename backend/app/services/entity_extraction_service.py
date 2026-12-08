"""
Entity Extraction and Normalization Service for CyberTrace AI.
Stage 7: Extracts, normalizes, deduplicates, and persists cybersecurity entities
from parsed RawLog records into the PostgreSQL 'entities' table.

Strictly preserves Stage 7 boundaries:
- No event correlation, attack-path reconstruction, or risk scoring.
- Allowed entity types: 'EXTERNAL_IP', 'USER_ACCOUNT', 'WORKSTATION', 'SERVER', 'DATABASE'.
- Allowed criticality: 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'.
- Fully idempotent: multiple runs on the same investigation update metadata without duplicate inserts.
"""

import csv
import io
import ipaddress
import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entity import Entity
from app.models.investigation import Investigation
from app.models.raw_log import RawLog
from app.models.uploaded_file import UploadedFile
from app.schemas.entity import EntityExtractionStatistics

logger = logging.getLogger(__name__)

# Valid entity types enforced by chk_entities_type constraint in PostgreSQL
VALID_ENTITY_TYPES = {"EXTERNAL_IP", "USER_ACCOUNT", "WORKSTATION", "SERVER", "DATABASE"}

# Valid criticality ratings enforced by chk_entities_criticality constraint
VALID_CRITICALITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}

# Regex for IPv4 / IPv6 detection
IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# RFC 5424 / RFC 3164 Syslog header regex: <PRI>[VERSION ]TIMESTAMP HOSTNAME APP-NAME ...
SYSLOG_HEADER_REGEX = re.compile(
    r"^<\d+>(?:\d+\s+)?(?:\S+)\s+([A-Za-z0-9_\-\.]+)"
)

# Common Syslog key-value extractors
KV_SRC_IP = re.compile(r"\b(?:SRC|SourceIP|src_ip|src)=([0-9\.]+)\b", re.IGNORECASE)
KV_DST_IP = re.compile(r"\b(?:DST|DestIP|dst_ip|dst)=([0-9\.]+)\b", re.IGNORECASE)
KV_USER = re.compile(r"\b(?:User|user|Account|username)=([A-Za-z0-9_\-\\\.@]+)\b")
KV_WORKSTATION = re.compile(r"\b(?:Workstation|workstation|SourceHost)=([A-Za-z0-9_\-\.]+)\b")
KV_EMAIL_TO = re.compile(r"\bto=<([^>@]+@[^>@]+)>\b", re.IGNORECASE)
KV_EMAIL_FROM = re.compile(r"\bfrom=<([^>@]+@[^>@]+)>\b", re.IGNORECASE)
KV_CLIENT_HOST_IP = re.compile(r"\bclient=([^\s\[]+)\[([0-9\.]+)\]", re.IGNORECASE)


# RFC 1918 & IPv6 ULA Enterprise Private Networks (used to distinguish internal enterprise assets from external IPs)
ENTERPRISE_INTERNAL_NETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),  # IPv6 Unique Local Addresses (RFC 4193)
]

# Documentation & Simulated External Networks (IETF RFC 5737 and RFC 3849)
DOCUMENTATION_TEST_NETS = [
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2 (Simulated External Adversary C2)
    ipaddress.ip_network("203.0.113.0/24"),   # TEST-NET-3 (Simulated External Scanner)
    ipaddress.ip_network("192.0.2.0/24"),     # TEST-NET-1
    ipaddress.ip_network("2001:db8::/32"),    # IPv6 Documentation
]

# Authoritative Known Enterprise Asset-to-IP Mapping (matching synthetic dataset generator & mockData.js)
KNOWN_ASSET_IPS: Dict[str, str] = {
    "10.0.1.15": "PC-01",
    "10.0.1.28": "PC-02",
    "10.0.2.5": "SERVER-01",
    "10.0.3.100": "DATABASE",
    "10.0.0.10": "MAIL-GW-01",
    "192.168.1.1": "EDGE-FW-01",
    "10.0.1.99": "JUMPBOX-DEV",
}


@dataclass
class RawCandidate:
    """Intermediate candidate extracted from a log line before database normalization."""
    entity_type: str
    raw_value: str
    display_name: Optional[str] = None
    criticality: str = "MEDIUM"
    associated_ip: Optional[str] = None
    associated_user: Optional[str] = None
    domain: Optional[str] = None
    timestamp: Optional[str] = None
    is_simulated: bool = False


class EntityExtractionService:
    """Service for extracting and normalizing entities from parsed raw logs."""

    # -------------------------------------------------------------------------
    # Normalization Utilities
    # -------------------------------------------------------------------------

    @staticmethod
    def normalize_ip(value: str) -> Optional[Tuple[str, bool, bool]]:
        """
        Validate and normalize an IPv4 or IPv6 address.
        Returns (canonical_ip_str, is_external, is_simulated_doc).
        Returns None if invalid, loopback, link-local, multicast, or unspecified.
        """
        if not value:
            return None
        cleaned = value.strip().strip("[]").strip("'\"")
        # Strip port if formatted as 198.51.100.45:443
        if ":" in cleaned and not (cleaned.count(":") > 1):
            cleaned = cleaned.split(":")[0]

        try:
            addr = ipaddress.ip_address(cleaned)
            # Exclude loopback, multicast, unspecified, or link-local host addresses
            if addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_link_local:
                return None

            # An IP is internal if it belongs to RFC 1918 enterprise subnets or IPv6 ULA (fc00::/7)
            is_internal = any(addr in net for net in ENTERPRISE_INTERNAL_NETS)

            # Check if address belongs to IETF documentation/test-net blocks (simulated external)
            is_doc = any(addr in net for net in DOCUMENTATION_TEST_NETS)

            if is_internal:
                return str(addr), False, False
            else:
                return str(addr), True, is_doc
        except ValueError:
            return None

    @staticmethod
    def normalize_user(value: str) -> Optional[Tuple[str, str, str]]:
        """
        Normalize a user account or email address.
        Returns (entity_value, display_name, criticality).
        entity_value is lowercased for case-insensitive database deduplication,
        while display_name preserves original capitalization.
        Returns None if invalid.
        """
        if not value:
            return None
        cleaned = value.strip().strip("'\"<>")
        if len(cleaned) < 2 or len(cleaned) > 255:
            return None
        # Reject purely numeric strings (ports, PIDs, timestamps)
        if cleaned.isdigit():
            return None
        # Reject generic log placeholders, traffic classifications, and action terms
        rejected_keywords = {
            "N/A", "NONE", "UNKNOWN", "-", "NULL", "ANONYMOUS",
            "BENIGN", "PORTSCAN", "DDOS", "DOS", "ATTACK", "BOTNET", "INFILTRATION",
            "NORMAL", "MALICIOUS", "SUSPICIOUS", "ANOMALY", "TRUE", "FALSE",
            "ALLOW", "DENY", "DROP", "REJECT", "ACCEPT", "SUCCESS", "FAILURE"
        }
        if cleaned.upper() in rejected_keywords:
            return None

        # Domain-qualified username handling: DOMAIN\user or user@domain.com
        username_part = cleaned
        if "\\" in cleaned:
            parts = cleaned.split("\\", 1)
            username_part = parts[1]
        elif "@" in cleaned:
            parts = cleaned.split("@", 1)
            username_part = parts[0]

        # Determine administrative criticality across standard admin role patterns
        admin_names = {
            "ADMIN", "ADMINISTRATOR", "ROOT", "SYSTEM", "SECADMIN",
            "SVC_BACKUP", "SVC-BACKUP", "DOMAIN ADMIN", "DOMAIN_ADMIN"
        }
        is_admin = (username_part.upper() in admin_names or cleaned.upper() in admin_names)
        criticality = "HIGH" if is_admin else "MEDIUM"

        # Normalized identifier is lowercased to prevent case-variant duplication;
        # display_name preserves human-readable original format.
        return cleaned.lower(), cleaned, criticality

    @staticmethod
    def normalize_hostname(value: str) -> Optional[Tuple[str, str, str]]:
        """
        Normalize a hostname/computer/asset identifier.
        Returns (normalized_value, entity_type, criticality).
        Returns None if invalid.
        """
        if not value:
            return None
        cleaned = value.strip().strip("'\"").rstrip(".")
        if len(cleaned) < 2 or len(cleaned) > 255:
            return None
        # Reject purely numeric or IP-like strings
        if cleaned.isdigit() or re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", cleaned):
            return None
        # Reject standard log keywords
        if cleaned.upper() in {
            "ACCEPT", "DROP", "REJECT", "ALLOW", "DENY", "TCP", "UDP", "HTTPS", "HTTP",
            "SMTP", "IMAP", "DNS", "N/A", "UNKNOWN", "KERNEL", "POSTFIX", "SYSTEM"
        }:
            return None

        upper_val = cleaned.upper()

        # 1. Database asset classification (checked prior to general server keywords)
        if any(db_kw in upper_val for db_kw in ["DATABASE", "DB-", "-DB", "SQL"]):
            return upper_val, "DATABASE", "CRITICAL"

        # 2. Server asset classification (firewalls, domain controllers, servers, gateways)
        if any(srv_kw in upper_val for srv_kw in [
            "SERVER", "SRV", "DC-", "-DC", "MAIL-GW", "MAIL_GW", "EDGE-FW", "EDGE_FW",
            "FIREWALL", "FW-", "-FW", "FW_", "JUMPBOX", "ROUTER", "GATEWAY"
        ]):
            is_core_dc = any(dc_kw in upper_val for dc_kw in ["SERVER-01", "DC-", "-DC", "DC0", "SRV-DC"])
            criticality = "CRITICAL" if is_core_dc else "HIGH"
            return upper_val, "SERVER", criticality

        # 3. Workstation asset classification
        if any(ws_kw in upper_val for ws_kw in ["PC-", "WS-", "LAPTOP", "DESKTOP", "CLIENT", "WORKSTATION"]):
            return upper_val, "WORKSTATION", "MEDIUM"

        # 4. Default fallback for named host assets (unknown hosts receive MEDIUM workstation)
        return upper_val, "WORKSTATION", "MEDIUM"

    # -------------------------------------------------------------------------
    # Format-Specific Candidate Extractors
    # -------------------------------------------------------------------------

    @classmethod
    def _resolve_host_associated_ip(
        cls,
        host_canonical: str,
        candidate_ip: Optional[str],
        peer_ip: Optional[str] = None,
        explicit_host_ip: bool = False,
    ) -> Optional[str]:
        """Return candidate_ip only when evidence indicates it belongs to host_canonical."""
        if not candidate_ip or not isinstance(candidate_ip, str):
            return None
        ip_norm = cls.normalize_ip(candidate_ip)
        if not ip_norm or ip_norm[1]:  # Only internal IPs belong to internal enterprise assets
            return None
        clean_ip = ip_norm[0]
        known_owner = KNOWN_ASSET_IPS.get(clean_ip)
        if known_owner is not None:
            return clean_ip if known_owner == host_canonical else None
        if explicit_host_ip:
            return clean_ip
        # For unknown internal IPs in directional logs, associate only if source == dest (local event)
        if peer_ip and isinstance(peer_ip, str):
            peer_norm = cls.normalize_ip(peer_ip)
            if peer_norm and peer_norm[0] == clean_ip:
                return clean_ip
        return None

    @classmethod
    def extract_from_csv_line(
        cls, raw_line: str, header_map: Optional[Dict[str, int]] = None
    ) -> List[RawCandidate]:
        """Extract entity candidates from a single CSV raw log line."""
        candidates: List[RawCandidate] = []
        try:
            reader = csv.reader(io.StringIO(raw_line))
            row = next(reader, None)
            if not row or not any(row):
                return []
        except Exception:
            return []

        # Default mapping for standard synthetic SIEM CSV:
        # timestamp,event_id,source_ip,dest_ip,source_port,dest_port,protocol,event_type,severity,asset_id,user,action,details
        ts_val = None
        if header_map and "timestamp" in header_map and header_map["timestamp"] < len(row):
            ts_val = row[header_map["timestamp"]].strip()
        elif len(row) > 0 and "T" in row[0] and "Z" in row[0]:
            ts_val = row[0].strip()

        # Map by header names if provided
        if header_map:
            src_ip_val = None
            dst_ip_val = None
            host_val = None
            user_val = None

            # Source & Destination IPs
            for ip_field in ["source_ip", "src_ip", "src", "client_ip"]:
                idx = header_map.get(ip_field)
                if idx is not None and idx < len(row) and row[idx].strip():
                    src_ip_val = row[idx].strip()
                    break

            for ip_field in ["dest_ip", "dst_ip", "dst"]:
                idx = header_map.get(ip_field)
                if idx is not None and idx < len(row) and row[idx].strip():
                    dst_ip_val = row[idx].strip()
                    break

            for host_field in ["asset_id", "hostname", "host", "computer", "source_computer", "dest_computer"]:
                idx = header_map.get(host_field)
                if idx is not None and idx < len(row) and row[idx].strip():
                    host_val = row[idx].strip()
                    break

            for user_field in ["user", "username", "account", "source_user", "destination_user"]:
                idx = header_map.get(user_field)
                if idx is not None and idx < len(row) and row[idx].strip():
                    user_val = row[idx].strip()
                    break

            # 1. Process Source IP
            if src_ip_val:
                ip_norm = cls.normalize_ip(src_ip_val)
                if ip_norm:
                    if ip_norm[1]:  # ONLY EXTERNAL IPs are emitted as EXTERNAL_IP entities
                        candidates.append(RawCandidate(
                            entity_type="EXTERNAL_IP",
                            raw_value=ip_norm[0],
                            display_name=ip_norm[0],
                            criticality="MEDIUM",
                            timestamp=ts_val,
                            is_simulated=ip_norm[2],
                        ))
                    elif ip_norm[0] in KNOWN_ASSET_IPS:
                        # Internal IP confidently associated with a known enterprise asset
                        target_asset = KNOWN_ASSET_IPS[ip_norm[0]]
                        hn = cls.normalize_hostname(target_asset)
                        if hn:
                            candidates.append(RawCandidate(
                                entity_type=hn[1],
                                raw_value=hn[0],
                                display_name=hn[0],
                                criticality=hn[2],
                                associated_ip=ip_norm[0],
                                timestamp=ts_val,
                            ))

            # 2. Process Destination IP
            if dst_ip_val:
                ip_norm = cls.normalize_ip(dst_ip_val)
                if ip_norm:
                    if ip_norm[1]:  # ONLY EXTERNAL IPs are emitted as EXTERNAL_IP entities
                        candidates.append(RawCandidate(
                            entity_type="EXTERNAL_IP",
                            raw_value=ip_norm[0],
                            display_name=ip_norm[0],
                            criticality="MEDIUM",
                            timestamp=ts_val,
                            is_simulated=ip_norm[2],
                        ))
                    elif ip_norm[0] in KNOWN_ASSET_IPS:
                        target_asset = KNOWN_ASSET_IPS[ip_norm[0]]
                        hn = cls.normalize_hostname(target_asset)
                        if hn:
                            candidates.append(RawCandidate(
                                entity_type=hn[1],
                                raw_value=hn[0],
                                display_name=hn[0],
                                criticality=hn[2],
                                associated_ip=ip_norm[0],
                                timestamp=ts_val,
                            ))

            # 3. Process Asset / Host
            if host_val:
                host_norm = cls.normalize_hostname(host_val)
                if host_norm:
                    assoc_ip = cls._resolve_host_associated_ip(
                        host_norm[0], src_ip_val, peer_ip=dst_ip_val
                    ) or cls._resolve_host_associated_ip(
                        host_norm[0], dst_ip_val, peer_ip=src_ip_val
                    )
                    candidates.append(RawCandidate(
                        entity_type=host_norm[1],
                        raw_value=host_norm[0],
                        display_name=host_norm[0],
                        criticality=host_norm[2],
                        associated_ip=assoc_ip,
                        timestamp=ts_val,
                    ))

            # 4. Process User
            if user_val:
                user_norm = cls.normalize_user(user_val)
                if user_norm:
                    candidates.append(RawCandidate(
                        entity_type="USER_ACCOUNT",
                        raw_value=user_norm[0],
                        display_name=user_norm[1],
                        criticality=user_norm[2],
                        timestamp=ts_val,
                    ))
        else:
            # Fallback heuristic: check if line conforms to standard SIEM layout
            # (First column is an ISO timestamp starting with YYYY-MM-DD)
            is_siem_format = (
                len(row) >= 11
                and bool(re.match(r"^\d{4}-\d{2}-\d{2}", row[0].strip()))
            )
            if is_siem_format:
                # Col 2: source_ip, Col 3: dest_ip, Col 9: asset_id, Col 10: user
                src_ip_val = row[2].strip() if len(row) > 2 else None
                dst_ip_val = row[3].strip() if len(row) > 3 else None
                host_val = row[9].strip() if len(row) > 9 else None
                user_val = row[10].strip() if len(row) > 10 else None

                if src_ip_val:
                    ip_norm = cls.normalize_ip(src_ip_val)
                    if ip_norm:
                        if ip_norm[1]:
                            candidates.append(RawCandidate(
                                entity_type="EXTERNAL_IP",
                                raw_value=ip_norm[0],
                                display_name=ip_norm[0],
                                criticality="MEDIUM",
                                timestamp=ts_val,
                                is_simulated=ip_norm[2],
                            ))
                        elif ip_norm[0] in KNOWN_ASSET_IPS:
                            target_asset = KNOWN_ASSET_IPS[ip_norm[0]]
                            hn = cls.normalize_hostname(target_asset)
                            if hn:
                                candidates.append(RawCandidate(
                                    entity_type=hn[1],
                                    raw_value=hn[0],
                                    display_name=hn[0],
                                    criticality=hn[2],
                                    associated_ip=ip_norm[0],
                                    timestamp=ts_val,
                                ))

                if dst_ip_val:
                    ip_norm = cls.normalize_ip(dst_ip_val)
                    if ip_norm:
                        if ip_norm[1]:
                            candidates.append(RawCandidate(
                                entity_type="EXTERNAL_IP",
                                raw_value=ip_norm[0],
                                display_name=ip_norm[0],
                                criticality="MEDIUM",
                                timestamp=ts_val,
                                is_simulated=ip_norm[2],
                            ))
                        elif ip_norm[0] in KNOWN_ASSET_IPS:
                            target_asset = KNOWN_ASSET_IPS[ip_norm[0]]
                            hn = cls.normalize_hostname(target_asset)
                            if hn:
                                candidates.append(RawCandidate(
                                    entity_type=hn[1],
                                    raw_value=hn[0],
                                    display_name=hn[0],
                                    criticality=hn[2],
                                    associated_ip=ip_norm[0],
                                    timestamp=ts_val,
                                ))

                if host_val:
                    host_norm = cls.normalize_hostname(host_val)
                    if host_norm:
                        assoc_ip = cls._resolve_host_associated_ip(
                            host_norm[0], src_ip_val, peer_ip=dst_ip_val
                        ) or cls._resolve_host_associated_ip(
                            host_norm[0], dst_ip_val, peer_ip=src_ip_val
                        )
                        candidates.append(RawCandidate(
                            entity_type=host_norm[1],
                            raw_value=host_norm[0],
                            display_name=host_norm[0],
                            criticality=host_norm[2],
                            associated_ip=assoc_ip,
                            timestamp=ts_val,
                        ))

                if user_val:
                    user_norm = cls.normalize_user(user_val)
                    if user_norm:
                        candidates.append(RawCandidate(
                            entity_type="USER_ACCOUNT",
                            raw_value=user_norm[0],
                            display_name=user_norm[1],
                            criticality=user_norm[2],
                            timestamp=ts_val,
                        ))
            else:
                # For non-SIEM CSV formats (such as CICIDS2017 network flows),
                # inspect cells ONLY for valid EXTERNAL IP addresses.
                # Strictly DO NOT create users, hosts, or databases from arbitrary columns!
                for cell in row:
                    cell_val = cell.strip()
                    if cell_val and ("." in cell_val or ":" in cell_val):
                        ip_norm = cls.normalize_ip(cell_val)
                        if ip_norm and ip_norm[1]:  # ONLY EXTERNAL!
                            candidates.append(RawCandidate(
                                entity_type="EXTERNAL_IP",
                                raw_value=ip_norm[0],
                                display_name=ip_norm[0],
                                criticality="MEDIUM",
                                timestamp=ts_val,
                                is_simulated=ip_norm[2],
                            ))

        return candidates

    @classmethod
    def extract_from_json_line(cls, raw_line: str) -> List[RawCandidate]:
        """Extract entity candidates from a JSON or NDJSON log line."""
        candidates: List[RawCandidate] = []
        try:
            data = json.loads(raw_line)
        except Exception:
            return []

        # Handle top-level object
        if not isinstance(data, dict):
            return []

        ts_val = data.get("timestamp") or data.get("@timestamp")

        # 1. IP Addresses: Only EXTERNAL IPs are emitted as EXTERNAL_IP entities
        for key in ["host_ip", "source_ip", "dest_ip", "src_ip", "dst_ip", "ip_address", "ip"]:
            val = data.get(key)
            if val and isinstance(val, str):
                ip_norm = cls.normalize_ip(val)
                if ip_norm and ip_norm[1]:  # ONLY EXTERNAL
                    candidates.append(RawCandidate(
                        entity_type="EXTERNAL_IP",
                        raw_value=ip_norm[0],
                        display_name=ip_norm[0],
                        criticality="MEDIUM",
                        timestamp=ts_val,
                        is_simulated=ip_norm[2],
                    ))

        # 2. Host / Asset ID (asset_id, hostname, host, computer_name)
        explicit_host_ip_val = data.get("host_ip")
        fallback_src_ip = data.get("source_ip")
        fallback_dst_ip = data.get("dest_ip")
        for key in ["asset_id", "hostname", "host", "computer_name"]:
            val = data.get(key)
            if val and isinstance(val, str):
                host_norm = cls.normalize_hostname(val)
                if host_norm:
                    assoc_ip = cls._resolve_host_associated_ip(
                        host_norm[0], explicit_host_ip_val, explicit_host_ip=True
                    )
                    if not assoc_ip and not explicit_host_ip_val:
                        assoc_ip = cls._resolve_host_associated_ip(
                            host_norm[0], fallback_src_ip, peer_ip=fallback_dst_ip
                        )
                    candidates.append(RawCandidate(
                        entity_type=host_norm[1],
                        raw_value=host_norm[0],
                        display_name=host_norm[0],
                        criticality=host_norm[2],
                        associated_ip=assoc_ip,
                        timestamp=ts_val,
                    ))

        # 3. User Accounts (user, username, account)
        for key in ["user", "username", "account", "user_name"]:
            val = data.get(key)
            if val and isinstance(val, str):
                user_norm = cls.normalize_user(val)
                if user_norm:
                    candidates.append(RawCandidate(
                        entity_type="USER_ACCOUNT",
                        raw_value=user_norm[0],
                        display_name=user_norm[1],
                        criticality=user_norm[2],
                        timestamp=ts_val,
                    ))

        # 4. Command line or details scanning for external IPs (e.g., C2 socket references)
        for key in ["command_line", "details", "message"]:
            text_val = data.get(key)
            if text_val and isinstance(text_val, str):
                for match in IPV4_REGEX.findall(text_val):
                    ip_norm = cls.normalize_ip(match)
                    # Only register if external IP (to avoid cluttering with internal subnet strings)
                    if ip_norm and ip_norm[1]:
                        candidates.append(RawCandidate(
                            entity_type="EXTERNAL_IP",
                            raw_value=ip_norm[0],
                            display_name=ip_norm[0],
                            criticality="MEDIUM",
                            timestamp=ts_val,
                            is_simulated=ip_norm[2],
                        ))

        return candidates

    @classmethod
    def extract_from_syslog_line(cls, raw_line: str) -> List[RawCandidate]:
        """Extract entity candidates from an RFC 5424 / RFC 3164 Syslog log line."""
        candidates: List[RawCandidate] = []
        line = raw_line.strip()
        if not line:
            return []

        # 1. Syslog Header Hostname (e.g. <134>1 2026-10-11T00:31:12Z EDGE-FW-01 ...)
        header_match = SYSLOG_HEADER_REGEX.match(line)
        header_host = None
        if header_match:
            raw_host = header_match.group(1)
            host_norm = cls.normalize_hostname(raw_host)
            if host_norm:
                header_host = host_norm[0]
                candidates.append(RawCandidate(
                    entity_type=host_norm[1],
                    raw_value=host_norm[0],
                    display_name=host_norm[0],
                    criticality=host_norm[2],
                ))

        # 2. Key-Value IPs (SRC=... DST=...) - ONLY EXTERNAL IPs emitted as EXTERNAL_IP entities
        for match in KV_SRC_IP.findall(line):
            ip_norm = cls.normalize_ip(match)
            if ip_norm and ip_norm[1]:  # ONLY EXTERNAL
                candidates.append(RawCandidate(
                    entity_type="EXTERNAL_IP",
                    raw_value=ip_norm[0],
                    display_name=ip_norm[0],
                    criticality="MEDIUM",
                    is_simulated=ip_norm[2],
                ))

        for match in KV_DST_IP.findall(line):
            ip_norm = cls.normalize_ip(match)
            if ip_norm and ip_norm[1]:  # ONLY EXTERNAL
                candidates.append(RawCandidate(
                    entity_type="EXTERNAL_IP",
                    raw_value=ip_norm[0],
                    display_name=ip_norm[0],
                    criticality="MEDIUM",
                    is_simulated=ip_norm[2],
                ))

        # 3. Postfix client=hostname[IP]
        for host_m, ip_m in KV_CLIENT_HOST_IP.findall(line):
            ip_norm = cls.normalize_ip(ip_m)
            if ip_norm and ip_norm[1]:  # ONLY EXTERNAL
                candidates.append(RawCandidate(
                    entity_type="EXTERNAL_IP",
                    raw_value=ip_norm[0],
                    display_name=ip_norm[0],
                    criticality="MEDIUM",
                    is_simulated=ip_norm[2],
                ))

        # 4. Email accounts: to=<staff@enterprise.local>, from=<...>
        for email in KV_EMAIL_TO.findall(line):
            user_norm = cls.normalize_user(email)
            if user_norm:
                candidates.append(RawCandidate(
                    entity_type="USER_ACCOUNT",
                    raw_value=user_norm[0],
                    display_name=user_norm[1],
                    criticality=user_norm[2],
                ))

        for email in KV_EMAIL_FROM.findall(line):
            user_norm = cls.normalize_user(email)
            if user_norm:
                candidates.append(RawCandidate(
                    entity_type="USER_ACCOUNT",
                    raw_value=user_norm[0],
                    display_name=user_norm[1],
                    criticality=user_norm[2],
                ))

        # 5. Windows Security Audit: User=... Workstation=... SourceIP=...
        for user_val in KV_USER.findall(line):
            user_norm = cls.normalize_user(user_val)
            if user_norm:
                candidates.append(RawCandidate(
                    entity_type="USER_ACCOUNT",
                    raw_value=user_norm[0],
                    display_name=user_norm[1],
                    criticality=user_norm[2],
                ))

        for ws_val in KV_WORKSTATION.findall(line):
            host_norm = cls.normalize_hostname(ws_val)
            if host_norm:
                assoc_ip = None
                sm = KV_SRC_IP.search(line)
                if sm:
                    dm = KV_DST_IP.search(line)
                    assoc_ip = cls._resolve_host_associated_ip(
                        host_norm[0], sm.group(1), peer_ip=dm.group(1) if dm else None
                    )
                candidates.append(RawCandidate(
                    entity_type=host_norm[1],
                    raw_value=host_norm[0],
                    display_name=host_norm[0],
                    criticality=host_norm[2],
                    associated_ip=assoc_ip,
                ))

        return candidates

    # -------------------------------------------------------------------------
    # Investigation-Scoped Extraction & Persistence Engine
    # -------------------------------------------------------------------------

    @classmethod
    def extract_entities_for_investigation(
        cls, db: Session, investigation_id: str
    ) -> EntityExtractionStatistics:
        """
        Extracts, normalizes, deduplicates, and persists entities for an investigation.
        Processes only successfully PARSED RawLog records.
        Idempotent: occurrence counts and provenance are deterministically computed
        from parsed logs without inflating counts or generating duplicates on re-runs.
        """
        # 1. Verify parent investigation exists
        investigation = db.get(Investigation, investigation_id)
        if not investigation:
            raise ValueError(f"Investigation '{investigation_id}' does not exist.")

        stats = EntityExtractionStatistics(investigation_id=investigation_id)

        # 2. Fetch all files belonging to this investigation to build format / header metadata
        uploaded_files = db.scalars(
            select(UploadedFile).where(UploadedFile.investigation_id == investigation_id)
        ).all()
        file_meta_map: Dict[int, Dict[str, Any]] = {}
        for uf in uploaded_files:
            file_meta_map[uf.id] = {
                "filename": uf.original_filename,
                "format": uf.file_format,
                "log_source": uf.log_source,
                "header_map": None,
            }

        # 3. Query only successfully PARSED raw logs for this investigation
        raw_logs = db.scalars(
            select(RawLog)
            .where(
                RawLog.investigation_id == investigation_id,
                RawLog.processing_status == "PARSED",
            )
            .order_by(RawLog.uploaded_file_id, RawLog.line_number)
        ).all()

        stats.total_raw_logs_examined = len(raw_logs)
        if not raw_logs:
            logger.info("No PARSED raw logs found for investigation %s", investigation_id)
            return stats

        # Count skipped / failed logs from DB for accounting accuracy
        failed_count = db.scalar(
            select(RawLog.id)
            .where(
                RawLog.investigation_id == investigation_id,
                RawLog.processing_status == "FAILED",
            )
        )
        stats.failed_logs = 1 if failed_count else 0

        # 4. Load all existing entities for this investigation into an in-memory lookup
        # Key: (entity_type, entity_value) -> Entity
        existing_entities = db.scalars(
            select(Entity).where(Entity.investigation_id == investigation_id)
        ).all()
        entity_cache: Dict[Tuple[str, str], Entity] = {
            (e.entity_type, e.entity_value): e for e in existing_entities
        }

        # 5. Deterministically collect candidate occurrences and provenance across all raw logs
        # Key: entity_key -> item dictionary
        collected_entities: Dict[Tuple[str, str], Dict[str, Any]] = {}
        total_occurrences = 0

        for rlog in raw_logs:
            file_info = file_meta_map.get(rlog.uploaded_file_id, {})
            fmt = file_info.get("format", "TEXT")
            filename = file_info.get("filename", "unknown.log")

            # First line of CSV might be header: cache header map for file
            header_map = file_info.get("header_map")
            if fmt == "CSV" and header_map is None and rlog.line_number == 1:
                try:
                    header_reader = csv.reader(io.StringIO(rlog.raw_content))
                    header_row = next(header_reader, [])
                    file_info["header_map"] = {
                        col.strip().lower(): i for i, col in enumerate(header_row)
                    }
                    stats.skipped_logs += 1
                    continue
                except Exception:
                    pass

            candidates: List[RawCandidate] = []
            try:
                if fmt == "CSV":
                    candidates = cls.extract_from_csv_line(rlog.raw_content, header_map=file_info.get("header_map"))
                elif fmt == "JSON":
                    candidates = cls.extract_from_json_line(rlog.raw_content)
                elif fmt == "SYSLOG":
                    candidates = cls.extract_from_syslog_line(rlog.raw_content)
                else:
                    candidates = cls.extract_from_syslog_line(rlog.raw_content)
                stats.successfully_processed_logs += 1
            except Exception as parse_err:
                stats.processing_errors.append(f"Line {rlog.line_number} in file #{rlog.uploaded_file_id}: {str(parse_err)}")
                continue

            # Aggregate occurrences in memory (deduplicating within the same raw log record)
            seen_in_rlog: Set[Tuple[str, str]] = set()
            for cand in candidates:
                if cand.entity_type not in VALID_ENTITY_TYPES:
                    continue

                entity_key = (cand.entity_type, cand.raw_value)
                if entity_key in seen_in_rlog:
                    if cand.associated_ip and entity_key in collected_entities:
                        collected_entities[entity_key]["associated_ips"].add(cand.associated_ip)
                    continue
                seen_in_rlog.add(entity_key)
                total_occurrences += 1

                if entity_key not in collected_entities:
                    collected_entities[entity_key] = {
                        "candidate": cand,
                        "occurrence_count": 1,
                        "first_seen_file": filename,
                        "first_seen_line": rlog.line_number,
                        "first_seen_timestamp": cand.timestamp,
                        "last_seen_file": filename,
                        "last_seen_line": rlog.line_number,
                        "last_seen_timestamp": cand.timestamp,
                        "raw_log_ids": {rlog.id},
                        "associated_ips": {cand.associated_ip} if cand.associated_ip else set(),
                        "associated_users": {cand.associated_user} if cand.associated_user else set(),
                    }
                else:
                    item = collected_entities[entity_key]
                    item["occurrence_count"] += 1
                    item["last_seen_file"] = filename
                    item["last_seen_line"] = rlog.line_number
                    if cand.timestamp:
                        item["last_seen_timestamp"] = cand.timestamp
                    item["raw_log_ids"].add(rlog.id)
                    if cand.associated_ip:
                        item["associated_ips"].add(cand.associated_ip)
                    if cand.associated_user:
                        item["associated_users"].add(cand.associated_user)

        # 6. Apply collected entities to database (idempotent upsert)
        new_entities_map: Dict[Tuple[str, str], Entity] = {}

        for entity_key, item in collected_entities.items():
            cand = item["candidate"]
            raw_ids_bounded = sorted(list(item["raw_log_ids"]))[:50]
            assoc_ips_sorted = sorted(list(item["associated_ips"]))
            assoc_users_sorted = sorted(list(item["associated_users"]))
            # Occurrence count represents distinct contributing raw-log records
            distinct_log_count = len(item["raw_log_ids"])

            if entity_key in entity_cache:
                # Update existing entity deterministically (no count doubling)
                entity = entity_cache[entity_key]
                meta = dict(entity.metadata_json or {})
                meta["occurrence_count"] = distinct_log_count
                meta["first_seen_file"] = meta.get("first_seen_file", item["first_seen_file"])
                meta["first_seen_line"] = meta.get("first_seen_line", item["first_seen_line"])
                if item["first_seen_timestamp"] and not meta.get("first_seen_timestamp"):
                    meta["first_seen_timestamp"] = item["first_seen_timestamp"]
                meta["last_seen_file"] = item["last_seen_file"]
                meta["last_seen_line"] = item["last_seen_line"]
                if item["last_seen_timestamp"]:
                    meta["last_seen_timestamp"] = item["last_seen_timestamp"]

                meta["raw_log_ids"] = raw_ids_bounded
                # Recompute associated_ips/users deterministically so stale poisoned entries are purged
                meta["associated_ips"] = assoc_ips_sorted
                meta["associated_users"] = assoc_users_sorted

                if cand.entity_type == "EXTERNAL_IP":
                    if cand.is_simulated:
                        meta["is_simulated_external"] = True
                        meta["address_type"] = "DOCUMENTATION_TEST_NET"
                    else:
                        meta["is_simulated_external"] = False
                        meta["address_type"] = "PUBLIC_GLOBALLY_REACHABLE"

                entity.metadata_json = meta
            else:
                # Create brand new entity instance
                init_meta = {
                    "occurrence_count": distinct_log_count,
                    "first_seen_file": item["first_seen_file"],
                    "first_seen_line": item["first_seen_line"],
                    "last_seen_file": item["last_seen_file"],
                    "last_seen_line": item["last_seen_line"],
                    "raw_log_ids": raw_ids_bounded,
                    "associated_ips": assoc_ips_sorted,
                    "associated_users": assoc_users_sorted,
                }
                if item["first_seen_timestamp"]:
                    init_meta["first_seen_timestamp"] = item["first_seen_timestamp"]
                if item["last_seen_timestamp"]:
                    init_meta["last_seen_timestamp"] = item["last_seen_timestamp"]

                if cand.entity_type == "EXTERNAL_IP":
                    if cand.is_simulated:
                        init_meta["is_simulated_external"] = True
                        init_meta["address_type"] = "DOCUMENTATION_TEST_NET"
                    else:
                        init_meta["is_simulated_external"] = False
                        init_meta["address_type"] = "PUBLIC_GLOBALLY_REACHABLE"

                new_entity = Entity(
                    investigation_id=investigation_id,
                    entity_type=cand.entity_type,
                    entity_value=cand.raw_value,
                    display_name=cand.display_name or cand.raw_value,
                    criticality=cand.criticality if cand.criticality in VALID_CRITICALITIES else "MEDIUM",
                    risk_score=None,
                    is_compromised=False,
                    is_quarantined=False,
                    metadata_json=init_meta,
                )
                new_entities_map[entity_key] = new_entity

        # 7. Atomic Database Persistence
        try:
            if new_entities_map:
                db.add_all(list(new_entities_map.values()))
            db.commit()
        except Exception as commit_err:
            db.rollback()
            logger.error("Database commit error during entity extraction: %s", commit_err)
            raise RuntimeError(f"Database transaction failure during entity persistence: {str(commit_err)}") from commit_err

        # 8. Compute Statistics
        stats.total_entity_occurrences = total_occurrences
        stats.new_entities_inserted = len(new_entities_map)
        stats.existing_entities_reused = len(collected_entities) - len(new_entities_map)
        stats.unique_entities_discovered = len(collected_entities)

        # Count by type
        counts: Dict[str, int] = {}
        for (etype, _), _ in collected_entities.items():
            counts[etype] = counts.get(etype, 0) + 1
        stats.entity_counts_by_type = counts

        return stats

    @staticmethod
    def get_entities_by_investigation(
        db: Session,
        investigation_id: str,
        entity_type: Optional[str] = None,
        skip: int = 0,
        limit: int = 100,
    ) -> List[Entity]:
        """Query extracted entities for a given investigation with optional type filtering."""
        stmt = (
            select(Entity)
            .where(Entity.investigation_id == investigation_id)
            .order_by(Entity.created_at.asc(), Entity.id.asc())
        )
        if entity_type:
            stmt = stmt.where(Entity.entity_type == entity_type.upper())

        stmt = stmt.offset(skip).limit(limit)
        return db.scalars(stmt).all()
