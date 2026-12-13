from pydantic import BaseModel, EmailStr
from typing import List, Optional, Any
from datetime import datetime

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
