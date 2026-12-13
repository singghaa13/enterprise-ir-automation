from sqlalchemy import Column, Integer, String, Boolean, ForeignKey, DateTime, JSON
from sqlalchemy.orm import relationship
import datetime
from database import Base

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    email = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    is_active = Column(Boolean, default=True)

class Endpoint(Base):
    __tablename__ = "endpoints"
    id = Column(Integer, primary_key=True, index=True)
    hostname = Column(String, unique=True, index=True)
    ip_address = Column(String)
    description = Column(String)
    username = Column(String, nullable=True)
    password = Column(String, nullable=True)
    scans = relationship("Scan", back_populates="endpoint", cascade="all, delete-orphan")

class Scan(Base):
    __tablename__ = "scans"
    id = Column(Integer, primary_key=True, index=True)
    endpoint_id = Column(Integer, ForeignKey("endpoints.id"))
    status = Column(String, default="pending") # pending, running, completed, failed
    deep = Column(Boolean, default=False, nullable=False, server_default="0")  # memory forensics included
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)
    endpoint = relationship("Endpoint", back_populates="scans")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")

class Finding(Base):
    __tablename__ = "findings"
    id = Column(Integer, primary_key=True, index=True)
    scan_id = Column(Integer, ForeignKey("scans.id"))
    category = Column(String)
    title = Column(String)
    severity = Column(String) # Low, Medium, High, Critical
    technique_id = Column(String)
    technique_name = Column(String)
    tactic = Column(String)
    description = Column(String)
    evidence = Column(JSON)
    recommendation = Column(String)
    scan = relationship("Scan", back_populates="findings")
