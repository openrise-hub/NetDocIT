# NetDocIT

NetDocIT is an offline-first, cross-platform (Windows and Linux) network discovery, topology mapping, and inventory reporting tool.

- **Windows:** Collects interfaces and routes via PowerShell, sweeps hosts with ARP-first ICMP/TCP probes, enriches via WMI and SNMP, and schedules daily scans with Task Scheduler.
- **Linux:** Collects interfaces and routes via `iproute2` (`/proc/net/arp` fallback), uses unprivileged ICMP datagram sockets (with `ping -c` fallback), runs credential-free NetBIOS/SMB2 Windows host identification and SNMP enrichment, and schedules daily scans with a `systemd` user timer (or `crontab` when no user session is available).

## Requirements

- **Prebuilt release binaries:** No Python installation required.
- **Source installs and development:** Python 3.10+ (`uv` recommended) and `git`.
  - **Windows:** PowerShell (built into Windows) for environment discovery and WMI host enumeration.
  - **Linux:** `iproute2` (`ip`), `ping`, and either `systemd` (`systemctl --user`) or `crontab` for daily scheduling.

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

## Install from Source

Using `uv` (recommended):

```bash
uv sync --locked
```

Using `pip`:

```bash
python -m pip install -e .
```

## Quick Start

NetDocIT bundles an offline Wireshark `manuf` snapshot (`data/manuf.gz`) and builds `data/vendors.sqlite` automatically on first run.

Run full discovery and generate reports:

```bash
uv run netdocit scan
```

Regenerate reports or topology from stored scan data:

```bash
uv run netdocit report
uv run netdocit map
```

Launch the interactive terminal dashboard:

```bash
uv run netdocit
```

Launch the local web dashboard (binds to `127.0.0.1:8080` by default):

```bash
uv run netdocit web
uv run netdocit web --host 0.0.0.0
```

Refresh the MAC vendor database (falls back offline to `data/manuf.gz`):

```bash
uv run netdocit update-vendors
```

Register a daily scan:

```bash
uv run netdocit schedule --time 08:30
```

## Outputs

- `REPORT.md`: Markdown inventory report
- `inventory.html`: Printable HTML inventory report
- `inventory.json`: Structured JSON export envelope
- `topology.html`: Interactive network topology map
- `data/netdocit.sqlite`: Local SQLite inventory and history database

Generated report and map files are runtime outputs and can be regenerated at any time from `data/netdocit.sqlite`.

## Commands

| Command | Description |
| --- | --- |
| `netdocit` | Launch the interactive terminal dashboard (TUI) |
| `netdocit scan` / `discover` | Run full discovery, asset resolution, mapping, and reporting |
| `netdocit report` | Build `REPORT.md`, `inventory.html`, and `inventory.json` from stored data |
| `netdocit map` | Build `topology.html` from stored data |
| `netdocit web [--host <addr>]` | Start the local web dashboard (defaults to `127.0.0.1:8080`) |
| `netdocit logs [--clear]` | Show or clear persisted scanner logs |
| `netdocit update-vendors [--source <path-or-url>] [--output <path>]` | Refresh `data/vendors.sqlite` from Wireshark `manuf` (falls back to IEEE `oui.csv` or bundled `data/manuf.gz`) |
| `netdocit schedule --time HH:mm` | Register a daily scan in Task Scheduler (Windows), `systemd` user timer, or `crontab` (Linux) |

Common flags:

- `-p`, `--profile {safe,balanced,aggressive}`: Scan profile (default: `balanced`)
- `--timeout <seconds>`: Script/probe timeout override
- `-c`, `--community <string>`: SNMP community string override
- `-q`, `--quiet`: Suppress interactive output for scheduled or headless runs
- `-v`, `--version`: Print the installed version

## Secret Configuration

- In production (`NETDOCIT_ENV=production`), SNMP community strings are loaded from the external JSON file path in `NETDOCIT_SECRETS_FILE`.
- In development mode, legacy credentials in `data/config.json` are still supported. If none are set, NetDocIT falls back to built-in default guesses (`public`, `monitor`, `read-only`).
- When `NETDOCIT_ENV=production` is set without a readable `NETDOCIT_SECRETS_FILE`, scans continue and record the credential loading error explicitly in run metadata and logs.

Example secrets file:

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

Windows (PowerShell):

```powershell
$env:NETDOCIT_SECRETS_FILE = "C:\secrets\netdocit-secrets.json"
uv run netdocit scan --profile safe
```

Linux (bash):

```bash
export NETDOCIT_SECRETS_FILE="/etc/netdocit/secrets.json"
uv run netdocit scan --profile safe
```

## Troubleshooting

- **Windows scheduled scans fail with access denied:** Run `netdocit schedule` from an elevated (Administrator) terminal to register the Task Scheduler job.
- **Linux `systemd` timer only runs while logged in:** Run `loginctl enable-linger "$USER"` so user timers keep firing without an active login session.
- **Linux ping sweep misses hosts or falls back to `ping`:** Unprivileged ICMP datagram sockets depend on `net.ipv4.ping_group_range`. If disabled, NetDocIT falls back to `ping -c 1 -W <sec>`.
- **Linux `netdocit schedule` fails to find `uv`:** Make sure `uv` is installed and available on `PATH` before registering the scheduled job.
- **Offline vendor lookup:** NetDocIT builds `data/vendors.sqlite` automatically from the bundled `data/manuf.gz` snapshot when no internet connection is available.
- **Web dashboard non-loopback warning:** The dashboard binds to `127.0.0.1` by default and rejects cross-origin scan requests. Only pass `--host` with a non-loopback address on trusted networks.

## Building Portable Releases

Windows standalone build (uses `uv`, PyInstaller, and writes `SHA256SUMS.txt`):

```powershell
.\tools\build_portable.ps1
```

Cross-platform release build, smoke test, and checksums:

```bash
uv run --no-sync --with pyinstaller==6.22.3 python tools/build_release.py build --target linux --output-dir dist/release
uv run --no-sync python tools/build_release.py smoke-test --artifact dist/release/netdocit-linux-x64.tar.gz
uv run --no-sync python tools/build_release.py checksums --input-dir dist/release
```

## Testing & Contributing

Run the test suite with:

```bash
uv run --no-sync pytest -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, linting, formatting, strict typechecking, and pull request guidelines.

## Third-Party Data Attribution

- MAC vendor data in `data/manuf.gz` is sourced from the [Wireshark `manuf` database](https://www.wireshark.org/download/automated/data/manuf.gz) (GPL-2.0-or-later), which aggregates the public IEEE MA-L, MA-M, and MA-S registries. Wireshark updates `manuf` weekly; avoid running `netdocit update-vendors` more than once per week.
