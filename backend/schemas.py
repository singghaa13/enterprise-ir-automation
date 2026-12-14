import ipaddress
import re

from pydantic import BaseModel, EmailStr, field_validator
from typing import List, Optional, Any
from datetime import datetime

# A DNS name, NetBIOS name or IP address. The hostname is written into a hosts file and
# handed to PowerShell, so anything else (spaces, new lines, '#', leading '-') is refused.
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_.\-]{0,252}[A-Za-z0-9_])?$")

# Users
class UserBase(BaseModel):
    email: EmailStr

class UserCreate(UserBase):
    password: str

class User(UserBase):
    id: int
    is_active: bool

    class Config:
        from_attributes = True

# Endpoints
class EndpointBase(BaseModel):
    hostname: str
    ip_address: Optional[str] = None
    description: Optional[str] = None
    username: Optional[str] = None

class EndpointCreate(EndpointBase):
    password: Optional[str] = None

    @field_validator("hostname")
    @classmethod
    def _check_hostname(cls, v: str) -> str:
        v = v.strip()
        if _HOSTNAME_RE.match(v):
            return v
        try:
            return str(ipaddress.ip_address(v))
        except ValueError:
            raise ValueError("Enter a hostname such as WS-001.corp.local or an IP address.")

    @field_validator("ip_address")
    @classmethod
    def _check_ip(cls, v: Optional[str]) -> Optional[str]:
        if v is None or not v.strip():
            return None
        try:
            return str(ipaddress.ip_address(v.strip()))
        except ValueError:
            raise ValueError("Enter a valid IPv4 or IPv6 address.")

    @field_validator("username", "password")
    @classmethod
    def _blank_to_none(cls, v: Optional[str]) -> Optional[str]:
        return v if v else None

class Endpoint(EndpointBase):
    id: int

    class Config:
        from_attributes = True

# Findings
class FindingBase(BaseModel):
    category: Optional[str] = None
    title: Optional[str] = None
    severity: Optional[str] = None
    technique_id: Optional[str] = None
    technique_name: Optional[str] = None
    tactic: Optional[str] = None
    description: Optional[str] = None
    evidence: Optional[Any] = None
    recommendation: Optional[str] = None

class Finding(FindingBase):
    id: int
    scan_id: int

    class Config:
        from_attributes = True

# Scans
class ScanBase(BaseModel):
    status: str = "pending"

class ScanCreate(ScanBase):
    endpoint_id: int
    deep: bool = False

class Scan(ScanBase):
    id: int
    endpoint_id: int
    deep: bool = False
    timestamp: datetime
    findings: List[Finding] = []

    class Config:
        from_attributes = True

# Token
class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    email: Optional[str] = None
