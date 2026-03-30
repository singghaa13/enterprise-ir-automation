import subprocess
import os
import json
import logging
from sqlalchemy.orm import Session
import models
from database import SessionLocal

# Configure basic logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Base path to the EIRA project scripts
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
WORKFLOW_SCRIPT = os.path.join(PROJECT_ROOT, "Scripts", "Invoke-IRWorkflow.ps1")

# Timeout for the scan subprocess (seconds)
SCAN_TIMEOUT = 300  # 5 minutes

def run_ir_workflow(scan_id: int, hostname: str):
    """Run the IR workflow in a background task with its own DB session."""
    # Create a fresh DB session for the background task
    db = SessionLocal()
    try:
        # Create a temporary hosts.txt just for this scan wrapper
        tmp_hosts_path = os.path.join(PROJECT_ROOT, f"hosts_{scan_id}.txt")
        with open(tmp_hosts_path, "w") as f:
            f.write(f"{hostname}\n")
        
        # Build PowerShell command
        cmd = [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f"& '{WORKFLOW_SCRIPT}' -TargetHostsPath '{tmp_hosts_path}'"
        ]
        
        # Determine environment variables for credentials
        # We pass credentials via environment to prevent them from hitting command line logs
        env = os.environ.copy()
        
        # Get credentials if any from the DB
        scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()
        endpoint = scan.endpoint if scan else None
        
        if endpoint and endpoint.username and endpoint.password:
            # Inject WinRM credentials
            env["WINRM_USER"] = endpoint.username
            env["WINRM_PASS"] = endpoint.password
            # Note: We rely on PowerShell script to use these variables automatically
        else:
            # If no credentials, we assume local or service-context remote.
            # To preserve existing behavior on same machine:
            if hostname.lower() in ["localhost", "127.0.0.1", os.environ.get("COMPUTERNAME", "").lower()]:
                cmd[-1] += " -LocalOnly"
        
        logger.info(f"Running IR Workflow for scan {scan_id} on host {hostname}")
        logger.info(f"Command: {' '.join(cmd)}")
        if "WINRM_USER" in env:
            logger.info("WinRM credentials detected and passed via environment variables.")
        
        # Use a log file for output to prevent subprocess pipe buffer full hangs
        log_file_path = os.path.join(PROJECT_ROOT, f"scan_{scan_id}_output.log")
        
        with open(log_file_path, "w") as log_file:
            process = subprocess.run(
                cmd, 
                cwd=PROJECT_ROOT, 
                stdout=log_file,
                stderr=subprocess.STDOUT, 
                text=True, 
                timeout=SCAN_TIMEOUT,
                env=env
            )
        
        # Cleanup tmp hosts file
        if os.path.exists(tmp_hosts_path):
            os.remove(tmp_hosts_path)
        
        logger.info(f"Scan {scan_id} process finished.")
        logger.info(f"Scan {scan_id} return code: {process.returncode}")
            
        if process.returncode != 0:
            logger.error(f"Scan {scan_id} failed with return code {process.returncode}")
            try:
                with open(log_file_path, "r") as f:
                    logger.error(f"Output: {f.read()[-1000:]}")
            except Exception:
                pass
            _update_scan_status(db, scan_id, "failed")
            return
            
        # Parse output directory to find the JSON reports.
        reports_dir = os.path.join(PROJECT_ROOT, "Reports")
        _parse_latest_findings(db, scan_id, reports_dir, hostname)
        
        _update_scan_status(db, scan_id, "completed")
        logger.info(f"Scan {scan_id} completed successfully.")
        
    except subprocess.TimeoutExpired:
        logger.error(f"Scan {scan_id} timed out after {SCAN_TIMEOUT}s")
        # Cleanup tmp hosts file
        tmp_hosts_path = os.path.join(PROJECT_ROOT, f"hosts_{scan_id}.txt")
        if os.path.exists(tmp_hosts_path):
            os.remove(tmp_hosts_path)
        _update_scan_status(db, scan_id, "failed")
    except Exception as e:
        logger.error(f"Exception during scan {scan_id}: {str(e)}")
        _update_scan_status(db, scan_id, "failed")
    finally:
        db.close()

def _update_scan_status(db: Session, scan_id: int, status: str):
    scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()
    if scan:
        scan.status = status
        db.commit()

def _parse_latest_findings(db: Session, scan_id: int, reports_dir: str, hostname: str):
    import glob
    # Find all incident_findings_*.json files
    search_pattern = os.path.join(reports_dir, "incident_findings_*.json")
    files = glob.glob(search_pattern)
    
    if not files:
        logger.warning("No findings reports found.")
        return
        
    # Get the latest file
    latest_file = max(files, key=os.path.getctime)
    
    with open(latest_file, "r") as f:
        data = json.load(f)
        
    # Ensure data is a list
    if not isinstance(data, list):
        if isinstance(data, dict):
            # Sometimes PowerShell ConvertTo-Json outputs a single object instead of an array
            data = [data]
        else:
            logger.error(f"Unexpected JSON structure in {latest_file}: {type(data)}")
            return
            
    for entry in data:
        if not isinstance(entry, dict):
            continue
            
        try:
            # Only ingest findings that match our target host (case-insensitive)
            if entry.get("HostName", "").lower() == hostname.lower():
                finding = models.Finding(
                    scan_id=scan_id,
                    category=entry.get("Category"),
                    title=entry.get("Title"),
                    severity=entry.get("Severity"),
                    technique_id=entry.get("TechniqueId"),
                    technique_name=entry.get("TechniqueName"),
                    tactic=entry.get("Tactic"),
                    description=entry.get("Description"),
                    evidence=entry.get("Evidence"),
                    recommendation=entry.get("Recommendation")
                )
                db.add(finding)
        except Exception as e:
            logger.error(f"Failed to parse finding entry: {str(e)}")
            
    db.commit()
