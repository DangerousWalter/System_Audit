# SystemAudit.ps1

A self-contained, zero-dependency Windows system audit and optimization dashboard built with PowerShell 5.1+, HTML, CSS, and JavaScript. It collects hardware, storage, security, network, reliability, and software telemetry, then generates an interactive local HTML report—with an optional live `localhost` server mode for one-click safe cleanup and `winget` software updates.

## Requirements

* **OS:** Windows 10 or Windows 11
* **Shell:** Windows PowerShell 5.1+ (or PowerShell 7+)
* **Permissions:** **Run as Administrator** recommended (required for full SMART/NVMe counters, Defender/BitLocker status, Event Logs, and Windows Temp/Update Cache cleanup)
* **Optional:** `winget` (App Installer) for outdated software detection and one-click updates

---

## Features & Dashboard Tabs

* **Overall Health Score (0–100):** Weighted letter grade (`A`–`F`) calculated from Security, Storage, Reliability, and Performance metrics, with run-over-run delta badges.
* **Insights & Cleanup:** Actionable optimization recommendations plus either a **Copy Cleanup Command** button (static mode) or live one-click cleanup and **Stop Server** controls (`-Serve` mode).
* **Vulnerabilities & Fixes:** Checks Defender real-time protection, signature age, Firewall profiles, BitLocker encryption, SMBv1, UAC, RDP, Guest account, patch recency, BIOS age, and risky listening ports—each with a copyable fix command.
* **Hardware Upgrades:** Analyzes open RAM slots, mixed RAM speeds, max supported capacity, SSD/NVMe wear and thermals, HDD/SATA bottlenecks, low drive headroom, BIOS age, and laptop battery degradation.
* **Storage:**
  * Offline inline SVG **Drive Space Donut Chart** and **Reclaimable Space Bar Chart**
  * Drive usage bars, reclaimable locations, and user profile folder breakdown
  * **Top 20 Largest Files** across `Downloads`, `Desktop`, `Documents`, `Pictures`, `Videos`, and `Music`
  * **Hidden System Files & Browser Caches** (`hiberfil.sys`, `pagefile.sys`, `swapfile.sys`, Edge, Chrome, Brave, Firefox)
  * **Duplicate File Finder** (opt-in via `-FindDuplicates`, two-pass size + SHA-256 hash check for files $\ge 1\text{ MB}$)
* **Hardware:** CPU, BIOS, power plan, GPUs, RAM modules, laptop **Battery Health** (via native `powercfg /batteryreport /xml`), physical disks with SMART/NVMe counters, and collapsible **Top 10 Processes by RAM / CPU** tables.
* **Software:** Collapsible **Outdated Software (`winget`)** table (with one-click **Update** buttons in `-Serve` mode) and a searchable, sortable **Installed Software** inventory.
* **Startup Apps:** Collapsible **Registry Startup Apps (Enabled)** and **Non-Microsoft Scheduled Tasks (Enabled)** tables.
* **Network:** Local IP, gateway, DNS, Wi-Fi band/signal, gateway vs. internet latency (`1.1.1.1`), adapter packet errors/discards, and listening TCP ports mapped to owning processes.
* **Reliability:** Last 7 days of Critical/Error System events, BSODs, unexpected shutdowns (`Kernel-Power 41`), WHEA hardware errors, disk/NTFS warnings, GPU resets, and top crashing/hanging applications.
* **Usability:** Click-to-sort table headers, copy buttons on commands, Light/Dark theme toggle (persisted in `localStorage`), **Print / Save PDF** view (`@media print` expands all tabs and collapsed sections cleanly), and baseline history tracking (`last_audit.json`).

---

## Usage

Open **PowerShell as Administrator**, navigate to the folder containing `SystemAudit.ps1`, and run any of the commands below.

### Parameters

| Parameter | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-Serve` | Switch | Off | Starts a local loopback HTTP server (`http://localhost:<Port>/`) for live cleanup, `winget` upgrades, and server shutdown buttons. |
| `-Port` | Int | `8765` | Port used by the local server when `-Serve` is specified. |
| `-Cleanup` | Switch | Off | Prompts interactively in the terminal to safely clean User Temp, Windows Temp, Windows Update Cache, and Recycle Bin. |
| `-FindDuplicates` | Switch | Off | Enables the opt-in SHA-256 duplicate file scan ($\ge 1\text{ MB}$) in user profile folders. |
| `-ExportCsv` | Switch | Off | Exports raw data tables to CSV files inside `-OutputDir`. |
| `-KeepHistory` | Switch | Off | Saves a timestamped archive copy of the HTML report to `<OutputDir>\History\`. |
| `-OutputDir` | String | `Desktop\SystemAudit` | Output directory for reports, CSVs, and `last_audit.json`. |

### Common Examples

```powershell
# Standard read-only static HTML report
powershell -ExecutionPolicy Bypass -File .\SystemAudit.ps1

# Live dashboard mode (one-click cleanup & winget updates)
powershell -ExecutionPolicy Bypass -File .\SystemAudit.ps1 -Serve

# Live mode + duplicate file scan + timestamped archive copy
powershell -ExecutionPolicy Bypass -File .\SystemAudit.ps1 -Serve -FindDuplicates -KeepHistory

# Audit + interactive terminal cleanup prompts
powershell -ExecutionPolicy Bypass -File .\SystemAudit.ps1 -Cleanup

# Export CSVs alongside the HTML report
powershell -ExecutionPolicy Bypass -File .\SystemAudit.ps1 -ExportCsv
```

---

## Output Files

By default, files are written to `%USERPROFILE%\Desktop\SystemAudit\`:

* `SystemAudit_Report.html` — The self-contained dashboard report.
* `last_audit.json` — Snapshot of the previous run used to calculate KPI and Health Score deltas.
* `History\SystemAudit_YYYY-MM-DD_HHmm.html` — Timestamped copies (only when `-KeepHistory` is used).
* `*.csv` — Raw table exports (only when `-ExportCsv` is used).

---

## Security Notes (`-Serve` Mode)

* The local `HttpListener` binds strictly to `http://localhost:<Port>/` (loopback only).
* Every `POST` API call (`/api/cleanup`, `/api/upgrade`, `/api/shutdown`) requires a per-session random `X-Audit-Token` header generated at launch.
* `winget` package IDs are validated against `^[a-zA-Z0-9._\-]+$` before execution.
* Click **Stop Server** inside the dashboard (or press `Ctrl+C` in PowerShell) to exit cleanly.

---

## Troubleshooting

* **Disk Power-On / Uncorrected R/W Errors show `N/A`:** Systems configured in **RAID / Intel RST / VMD** mode in BIOS hide full NVMe SMART counters from Windows' `Get-StorageReliabilityCounter`. This is normal and safe to leave as-is (do not switch BIOS to AHCI without preparing Windows Safe Mode first).
* **Hidden system files (`hiberfil.sys`) missing:** If Hibernation / Fast Startup is turned off, `hiberfil.sys` won't exist on disk.
* **`winget` shows no outdated apps:** The check runs in a background job with a 25-second timeout so the audit never hangs if `winget` is slow or offline.