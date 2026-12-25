# NetDocIT

NetDocIT is a Windows-first network discovery and documentation tool.
It collects interface and route information, performs live host discovery, enriches data with host and SNMP details, and exports topology and inventory reports.

## Requirements

For contributors, maintainers, and users forking this repository:

- Python 3.10+
- Windows PowerShell (for discovery scripts)

For end users using the packaged installer:

- No Python setup required

## Download & Install

Prebuilt binaries and Python distributions are published on [GitHub Releases](https://github.com/openrise-hub/NetDocIT/releases/latest):

- **Windows (x64 standalone):** Download `NetDocIT-windows-x64.exe` and `SHA256SUMS.txt`. Verify the checksum and run directly:

```powershell
Get-FileHash NetDocIT-windows-x64.exe -Algorithm SHA256
.\NetDocIT-windows-x64.exe --help
```

- **Linux (x64 standalone):** Download `netdocit-linux-x64.tar.gz` and `SHA256SUMS.txt`. Verify, extract, and run:

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
tar -xzf netdocit-linux-x64.tar.gz
./netdocit --help
```

- **Python wheel (cross-platform):** Download `netdocit-*.whl` and install with `pip install netdocit-*.whl` (or `uv tool install netdocit-*.whl`).

## Installation

Using `uv`:

```powershell
uv sync
```

Using `pip`:

```powershell
python -m pip install -e .
```

## Portable Build

Build a standalone Windows executable with PyInstaller:

```powershell
.\tools\build_portable.ps1
```

The executable is written to `dist\portable\NetDocIT.exe` and carries the bundled templates and PowerShell scripts it needs at runtime.

## Quick Start

NetDocIT bundles an offline Wireshark `manuf` snapshot (`data/manuf.gz`) and builds `data/vendors.sqlite` automatically on first run. To refresh it from the latest live list (or rebuild offline from the bundled snapshot):

```powershell
uv run netdocit update-vendors
```

Run full discovery and generate reports:

```powershell
uv run netdocit scan
```

Run report generation from stored data:

```powershell
uv run netdocit report
```

Generate topology from stored data:

```powershell
uv run netdocit map
```

Open interactive dashboard:

```powershell
uv run netdocit
```

## Outputs

- `REPORT.md`: Markdown inventory report
- `inventory.html`: Printable HTML inventory dashboard
- `topology.html`: Interactive topology map
- `data/netdocit.sqlite`: Local scan database

Generated report/map artifacts are intended as runtime outputs and can be regenerated on demand.

## Source Of Truth

- SNMP enrichment source of truth: `src/backend/snmp_engine.py` (Python `pysnmp` implementation)

## Version Control Policy

- Commit source code, tests, templates, and configuration
- Do not rely on committed generated artifacts for operational state
- Regenerate `REPORT.md`, `inventory.html`, and `topology.html` from current scan data when needed

## Commands

- `scan` / `discover`: Run full discovery pipeline
- `report`: Build report artifacts from database state
- `map`: Build topology artifact from database state
- `logs`: Show persisted scanner logs
- `update-vendors [--source <path-or-url>] [--output <path>]`: Refresh `data/vendors.sqlite` from Wireshark `manuf` (falls back automatically to IEEE `oui.csv` or the bundled offline `data/manuf.gz` snapshot)
- `schedule --time HH:mm`: Register daily scheduled scan task (Administrator required)

## Secret Hygiene (Wave 4.3)

- Production mode expects SNMP communities from an external JSON file path set by `NETDOCIT_SECRETS_FILE`.
- Legacy `data/config.json` credentials remain available for backward-compatible development mode.
- If legacy credentials are empty in development mode, NetDocIT falls back to built-in default guesses (`public`, `monitor`, `read-only`).
- When `NETDOCIT_ENV=production` and no external secrets file is configured, scans continue but credential loading failures are explicit in run metadata and logs.

Example external secrets file:

```json
{
	"credentials": {
		"snmp": ["public", "monitor"]
	},
	"metadata": {
		"rotation_due": "2026-06-01T00:00:00",
		"expires_at": "2026-12-01T00:00:00"
	}
}
```

Usage:

```powershell
$env:NETDOCIT_SECRETS_FILE = "C:\secrets\netdocit-secrets.json"
uv run netdocit scan --profile safe
```

## Testing

```powershell
python -m unittest discover -v
```

## Notes

- The discovery pipeline is currently Windows-oriented because it depends on PowerShell scripts and Windows networking cmdlets.
- SNMP enrichment is handled in Python via `pysnmp`.

## Third-Party Data Attribution

- MAC vendor data in `data/manuf.gz` is sourced from the [Wireshark `manuf` database](https://www.wireshark.org/download/automated/data/manuf.gz) (GPL-2.0-or-later), which aggregates the public IEEE MA-L, MA-M, and MA-S registries. Wireshark updates `manuf` weekly; avoid running `netdocit update-vendors` more than once per week.
