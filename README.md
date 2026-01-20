# Windows Domain Incident Response Automation (PowerShell 7)

## Overview
This repository implements a **SOC-realistic Incident Response automation workflow** for Windows domain environments:

- **Collects** endpoint forensic artifacts (process tree + command line, network connections, security events, persistence artifacts).
- **Detects** suspicious activity using rule-based logic with **MITRE ATT&CK mapping**, severity, and remediation recommendations.
- **Reports** results in **JSON + CSV**, plus a legacy-compatible `incident_summary.json`.
- Supports **multi-host** collection over **WinRM** using a `hosts.txt` target list.

## Requirements
- **PowerShell 7.x** (required)
- WinRM enabled for remote execution (domain environments)
- Optional: Sysinternals `autoruns.exe` (if enabled in `config.json`)

No third-party PowerShell modules are used.

## Architecture (High Level)
- **Runner**: `Scripts\Invoke-IRWorkflow.ps1`
  - Loads `config.json`
  - Reads `hosts.txt`
  - Runs collection (local or WinRM)
  - Runs detections and writes reports
- **Library modules (dot-sourced)**: `Scripts\Lib\`
  - `IR.Config.ps1`: configuration + host list parsing
  - `IR.Logging.ps1`: JSONL structured logging
  - `IR.Collection.ps1`: artifact collection (local)
  - `IR.Detections.ps1`: detection rules → normalized findings objects
  - `IR.Reporting.ps1`: JSON + CSV + legacy summary report output
  - `IR.Security.ps1`: runtime safety checks (PS7 enforcement, admin detection)

## How to Run
### Local (single host)
From the repo root:

```powershell
pwsh .\IR_Project\Scripts\Invoke-IRWorkflow.ps1 -LocalOnly
```

### Multi-host (WinRM)
1. Edit `IR_Project\hosts.txt` (one host per line).
2. Run:

```powershell
pwsh .\IR_Project\Scripts\Invoke-IRWorkflow.ps1
```

### Backwards-compatible commands
These wrappers now call the new workflow:

```powershell
pwsh .\IR_Project\Scripts\Collect-Artifacts.ps1
pwsh .\IR_Project\Scripts\Analyze-And-Detect.ps1
```

## Detection Logic (What we flag)
Detections are intentionally **explainable** and produce a normalized finding object:

- **Privilege escalation signals**: Security Event IDs like **4672, 4728, 4732**
  - Mapped to MITRE technique IDs (example: `T1068`)
- **Suspicious parent-child processes**
  - Examples: `winword.exe -> powershell.exe`, `explorer.exe -> mshta.exe`
- **Unsigned / non-trusted binaries**
  - Uses `Get-AuthenticodeSignature` on process executable paths
- **Abnormal network ports / potential C2**
  - Flags outbound connections to suspicious ports (config-driven)
- **Suspicious persistence**
  - Run keys, scheduled tasks, services, and optional Autoruns output
  - Common heuristics: execution from **Temp/AppData/Downloads**, script-based actions

Each finding includes:
- **Severity**: Low / Medium / High / Critical
- **MITRE mapping**: technique ID + name + tactic (where applicable)
- **Remediation recommendation**: immediate next steps for SOC/IR

## Output
Artifacts (per host) are written to:
- `IR_Project\CollectedData\<HOST>_<RUNID>\`

Reports are written to:
- `IR_Project\Reports\incident_findings_<timestamp>.json`
- `IR_Project\Reports\incident_findings_<timestamp>.csv`
- `IR_Project\Reports\incident_summary.json` (legacy-friendly)

Structured logs are written to:
- `IR_Project\Logs\ir_run_<timestamp>.log` (JSON lines)

## Security & Best Practices
- **No hardcoded credentials**: WinRM uses the current session context.
- **Least privilege**:
  - The workflow can run without admin, but some artifacts (notably Security logs) may be incomplete.
  - The runner logs whether it had admin rights for auditability.
- **Input validation**:
  - `hosts.txt` parsing ignores blanks/comments and deduplicates entries.
  - Missing artifacts are handled safely (best-effort collection).
- **No third-party PowerShell modules** (enterprise change-control friendly).

## Limitations (Realistic)
- Rule-based detections are **heuristics**, not deterministic truth. Validate with additional telemetry (EDR, proxy, firewall).
- WinRM availability depends on enterprise configuration (GPO, firewall rules, listener configuration).
- Signature checks rely on endpoint certificate trust; “Valid” does not mean “benign”.

## Future Improvements
- Add hash collection (SHA256) and local allow/deny lists (still no third-party modules).
- Add baseline comparison (per-host “normal” ports/processes) to reduce false positives.
- Add optional collection of PowerShell Operational log and Sysmon (if deployed).
- Add packaging as a signed script + CI lint/testing pipeline.

