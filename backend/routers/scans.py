from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from typing import List
import models, schemas, auth
from database import get_db
from execution.runner import run_ir_workflow, check_deep_scan, is_local_host

router = APIRouter(
    prefix="/scans",
    tags=["scans"],
    # Scans run PowerShell against hosts with stored credentials: signed-in users only.
    dependencies=[Depends(auth.get_current_user)],
)

@router.post("/", response_model=schemas.Scan)
def trigger_scan(scan_in: schemas.ScanCreate, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    endpoint = db.query(models.Endpoint).filter(models.Endpoint.id == scan_in.endpoint_id).first()
    if not endpoint:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    
    if scan_in.deep:
        # Refuse up front rather than run a long scan that can't do what was asked
        if not is_local_host(endpoint.hostname):
            raise HTTPException(status_code=400, detail="Deep scans capture memory on the machine running EIRA, so they only work for this computer.")
        readiness = check_deep_scan()
        if not readiness.get("Ready"):
            raise HTTPException(status_code=409, detail="Deep scan not ready: " + " ".join(readiness.get("Problems") or []))
        running = db.query(models.Scan).filter(models.Scan.deep == True, models.Scan.status == "running").first()  # noqa: E712
        if running:
            raise HTTPException(status_code=409, detail=f"Deep scan {running.id} is still running; only one can run at a time.")

    scan = models.Scan(endpoint_id=endpoint.id, status="running", deep=scan_in.deep)
    db.add(scan)
    db.commit()
    db.refresh(scan)
    
    background_tasks.add_task(run_ir_workflow, scan.id, endpoint.hostname, scan_in.deep)
    return scan

@router.get("/deep/readiness")
def deep_scan_readiness():
    """Whether a deep (memory forensics) scan can run, and what's missing if not."""
    return check_deep_scan()

@router.post("/global", response_model=List[schemas.Scan])
def trigger_global_scan(background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    endpoints = db.query(models.Endpoint).all()
    scans = []
    
    for endpoint in endpoints:
        # Don't start a second scan on a host that is still being scanned.
        busy = db.query(models.Scan).filter(
            models.Scan.endpoint_id == endpoint.id, models.Scan.status.in_(["pending", "running"])
        ).first()
        if busy:
            continue
        scan = models.Scan(endpoint_id=endpoint.id, status="running")
        db.add(scan)
        db.commit()
        db.refresh(scan)
        background_tasks.add_task(run_ir_workflow, scan.id, endpoint.hostname)
        scans.append(scan)
        
    return scans

@router.get("/", response_model=List[schemas.Scan])
def list_scans(skip: int = 0, limit: int = 100, db: Session = Depends(get_db)):
    # Newest first, so the limit drops the oldest scans rather than the latest ones.
    scans = db.query(models.Scan).order_by(models.Scan.id.desc()).offset(skip).limit(limit).all()
    return scans

@router.get("/{scan_id}", response_model=schemas.Scan)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan

@router.get("/{scan_id}/findings", response_model=List[schemas.Finding])
def get_scan_findings(scan_id: int, db: Session = Depends(get_db)):
    findings = db.query(models.Finding).filter(models.Finding.scan_id == scan_id).all()
    return findings

@router.get("/{scan_id}/log")
def get_scan_log(scan_id: int, db: Session = Depends(get_db)):
    import os
    from fastapi.responses import PlainTextResponse
    
    # Verify scan exists for security
    scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
        
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    log_path = os.path.join(project_root, f"scan_{scan_id}_output.log")
    
    if not os.path.exists(log_path):
        raise HTTPException(status_code=404, detail="Log file for this scan does not exist or has been deleted.")
        
    # PowerShell output isn't always valid UTF-8; don't fail the request over one bad byte.
    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        content = f.read()
        
    return PlainTextResponse(content)
