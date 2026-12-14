import glob
import json
import logging
import os
import subprocess

from sqlalchemy.orm import Session

import models
from database import SessionLocal

# Configure basic logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Base path to the EIRA project scripts
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
WORKFLOW_SCRIPT = os.path.join(PROJECT_ROOT, "Scripts", "Invoke-IRWorkflow.ps1")
BASE_CONFIG = os.path.join(PROJECT_ROOT, "config.json")

# Timeout for the scan subprocess (seconds)
SCAN_TIMEOUT = 600  # 10 minutes: collection ~1 min, Autoruns signature checks ~2 min, plus remote overhead
# Deep scans also capture all of RAM and run several Volatility plugins over it
DEEP_SCAN_TIMEOUT = 3 * 60 * 60

# Deep-scan problems: regular findings are still stored, but the scan is marked failed
# because the memory analysis the user asked for didn't fully happen.
DEEP_SCAN_FAILURE_MARKER = "Deep scan failed"

# Log lines written by Invoke-IRWorkflow.ps1 when a host could not be collected.
# The script skips such hosts and still exits 0, so the exit code alone can't tell us.
COLLECTION_FAILURE_MARKERS = (
    "Local collection failed",
    "Remote collection failed",
    "Remote collection disabled",
    "No hosts to process",
    "Failed to load hosts list",
    "Failed to load configuration",
)


def is_local_host(hostname: str) -> bool:
    # Keep in step with $isLocal in Scripts/Invoke-IRWorkflow.ps1
    names = {"localhost", "127.0.0.1", "::1", "."}
    computer = os.environ.get("COMPUTERNAME", "").lower()
    if computer:
        names.add(computer)
    return hostname.strip().lower() in names


def check_deep_scan() -> dict:
    """Ask the workflow script whether a deep scan can run here (admin, tools, disk space)."""
    cmd = ["pwsh", "-NoProfile", "-NonInteractive", "-Command",
           f"& {_ps_quote(WORKFLOW_SCRIPT)} -CheckDeepScan -ConfigPath {_ps_quote(BASE_CONFIG)}"]
    try:
        out = subprocess.run(cmd, cwd=PROJECT_ROOT, capture_output=True, text=True, timeout=60)
        return json.loads(out.stdout)
    except FileNotFoundError:
        return {"Ready": False, "Problems": ["PowerShell 7 (pwsh) is not installed."]}
    except (subprocess.TimeoutExpired, ValueError) as e:
        return {"Ready": False, "Problems": [f"Readiness check failed: {e}"]}


def _ps_quote(value: str) -> str:
    """Quote a string as a single-quoted PowerShell literal."""
    return "'" + value.replace("'", "''") + "'"


def _scan_reports_dir(scan_id: int) -> str:
    return os.path.join(PROJECT_ROOT, "Reports", f"scan_{scan_id}")


def _write_scan_config(scan_id: int) -> str:
    """Copy config.json with ReportsRoot pointed at a folder used only by this scan.

    Each scan gets its own report folder, so concurrent scans can't read each
    other's results and a scan with no findings never picks up an older report.
    """
    with open(BASE_CONFIG, "r", encoding="utf-8-sig") as f:
        config = json.load(f)
    # "./" prefix lets Get-IRConfig resolve it relative to the project root.
    config["ReportsRoot"] = f"./Reports/scan_{scan_id}"
    config_path = os.path.join(PROJECT_ROOT, f"config_scan_{scan_id}.json")
    with open(config_path, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2)
    return config_path


def run_ir_workflow(scan_id: int, hostname: str, deep: bool = False):
    """Run the IR workflow in a background task with its own DB session."""
    db = SessionLocal()
    tmp_hosts_path = os.path.join(PROJECT_ROOT, f"hosts_{scan_id}.txt")
    config_path = None
    try:
        # Temporary hosts file just for this scan
        with open(tmp_hosts_path, "w") as f:
            f.write(f"{hostname}\n")

        config_path = _write_scan_config(scan_id)

        cmd = [
            "pwsh",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            f"& {_ps_quote(WORKFLOW_SCRIPT)} -TargetHostsPath {_ps_quote(tmp_hosts_path)} "
            f"-ConfigPath {_ps_quote(config_path)}",
        ]

        # Credentials go through the environment so they stay out of command-line logs
        env = os.environ.copy()

        scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()
        endpoint = scan.endpoint if scan else None

        if endpoint and endpoint.username and endpoint.password:
            env["WINRM_USER"] = endpoint.username
            env["WINRM_PASS"] = endpoint.password
        elif is_local_host(hostname):
            # No credentials and the target is this machine: collect locally
            cmd[-1] += " -LocalOnly"
        if deep:
            cmd[-1] += " -DeepScan"
        timeout = DEEP_SCAN_TIMEOUT if deep else SCAN_TIMEOUT

        logger.info(f"Running IR Workflow for scan {scan_id} on host {hostname}")
        logger.info(f"Command: {' '.join(cmd)}")
        if "WINRM_USER" in env:
            logger.info("WinRM credentials detected and passed via environment variables.")

        # Write output to a file to avoid subprocess pipe-buffer hangs
        log_file_path = os.path.join(PROJECT_ROOT, f"scan_{scan_id}_output.log")
        with open(log_file_path, "w") as log_file:
            process = subprocess.run(
                cmd,
                cwd=PROJECT_ROOT,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=timeout,
                env=env,
            )

        logger.info(f"Scan {scan_id} return code: {process.returncode}")
        output = _read_text(log_file_path)

        if process.returncode != 0:
            logger.error(f"Scan {scan_id} failed with return code {process.returncode}")
            logger.error(f"Output: {output[-1000:]}")
            _update_scan_status(db, scan_id, "failed")
            return

        failure = next((m for m in COLLECTION_FAILURE_MARKERS if m in output), None)
        if failure:
            logger.error(f"Scan {scan_id} could not collect from {hostname}: {failure}")
            _update_scan_status(db, scan_id, "failed")
            return

        count = _ingest_findings(db, scan_id, _scan_reports_dir(scan_id))
        if deep and DEEP_SCAN_FAILURE_MARKER in output:
            logger.error(f"Scan {scan_id}: memory analysis did not complete; see the scan log.")
            _update_scan_status(db, scan_id, "failed")
            return
        _update_scan_status(db, scan_id, "completed")
        logger.info(f"Scan {scan_id} completed with {count} findings.")

    except subprocess.TimeoutExpired:
        logger.error(f"Scan {scan_id} timed out after {timeout}s")
        _update_scan_status(db, scan_id, "failed")
    except Exception as e:
        logger.error(f"Exception during scan {scan_id}: {str(e)}")
        db.rollback()
        _update_scan_status(db, scan_id, "failed")
    finally:
        for path in (tmp_hosts_path, config_path):
            if path and os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass
        db.close()


def _read_text(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _update_scan_status(db: Session, scan_id: int, status: str):
    scan = db.query(models.Scan).filter(models.Scan.id == scan_id).first()
    if scan:
        scan.status = status
        db.commit()


def _extract_findings(data) -> list:
    """Return the list of finding dicts from a parsed report.

    Write-IRReports produces {"ExecutiveSummary", "HostMetadata", "Findings"}.
    ConvertTo-Json turns a one-item list into a bare object, so handle that too,
    plus a plain list for older report formats.
    """
    if isinstance(data, dict):
        if "Findings" in data:
            data = data["Findings"]
        else:
            data = [data]
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    return [entry for entry in data if isinstance(entry, dict)]


def _ingest_findings(db: Session, scan_id: int, reports_dir: str) -> int:
    """Store every finding from this scan's own report folder. Returns the count."""
    files = sorted(glob.glob(os.path.join(reports_dir, "incident_findings_*.json")))
    if not files:
        # The workflow writes no report when there are no findings.
        logger.info(f"No findings report for scan {scan_id}; host produced no findings.")
        return 0

    count = 0
    for path in files:
        try:
            with open(path, "r", encoding="utf-8-sig") as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            logger.error(f"Could not read report {path}: {e}")
            continue

        for entry in _extract_findings(data):
            db.add(models.Finding(
                scan_id=scan_id,
                category=entry.get("Category"),
                title=entry.get("Title"),
                severity=entry.get("Severity"),
                technique_id=entry.get("TechniqueId"),
                technique_name=entry.get("TechniqueName"),
                tactic=entry.get("Tactic"),
                description=entry.get("Description"),
                evidence=entry.get("Evidence"),
                recommendation=entry.get("Recommendation"),
            ))
            count += 1

    db.commit()
    return count
