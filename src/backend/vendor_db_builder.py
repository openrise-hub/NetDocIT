from __future__ import annotations

import csv
import gzip
import http.client
import io
import os
import re
import sqlite3
import tempfile
import urllib.parse
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from .runtime_paths import resource_path, runtime_path

WIRESHARK_MANUF_URL = "https://www.wireshark.org/download/automated/data/manuf"
IEEE_OUI_CSV_URL = "https://standards-oui.ieee.org/oui/oui.csv"
USER_AGENT = "NetDocIT/0.1 (+https://github.com/openrise-hub/NetDocIT)"

_OUI_HEX_LENGTH = 6
_MIN_MANUF_COLUMNS = 2
_FULL_NAME_COLUMNS = 3
_SUPPORTED_BIT_LENGTHS = {24: 6, 28: 7, 36: 9}
_ALLOWED_URL_SCHEMES = frozenset({"http", "https"})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_HTTP_OK = 200
_MAX_REDIRECTS = 5
_HEX_RE = re.compile(r"^[0-9A-F]+$")
_MIN_REMOTE_ENTRIES = 1000


def bundled_manuf_path() -> Path:
    packaged = resource_path("src", "backend", "data", "manuf.gz")
    if packaged.exists():
        return packaged
    return resource_path("data", "manuf.gz")


def _parse_prefix_spec(spec: str) -> str | None:
    parts = spec.strip().split("/", 1)
    raw_hex = re.sub(r"[:\-.]", "", parts[0]).upper()
    if not raw_hex or not _HEX_RE.match(raw_hex):
        return None
    if len(parts) == 1:
        return raw_hex if len(raw_hex) == _OUI_HEX_LENGTH else None
    try:
        bit_length = int(parts[1])
    except ValueError:
        return None
    nibble_count = _SUPPORTED_BIT_LENGTHS.get(bit_length)
    if nibble_count is None or len(raw_hex) < nibble_count:
        return None
    return raw_hex[:nibble_count]


def parse_manuf_text(text: str) -> dict[str, tuple[str, str]]:
    entries: dict[str, tuple[str, str]] = {}
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        columns = [col.strip() for col in line.split("\t") if col.strip()]
        if len(columns) < _MIN_MANUF_COLUMNS:
            columns = line.split(None, 2)
        if len(columns) < _MIN_MANUF_COLUMNS:
            continue
        prefix = _parse_prefix_spec(columns[0])
        if prefix is None:
            continue
        short_name = columns[1].strip()
        full_name = (
            columns[2].strip()
            if len(columns) >= _FULL_NAME_COLUMNS and columns[2].strip()
            else short_name
        )
        if not full_name:
            continue
        entries[prefix] = (full_name, short_name or full_name)
    return entries


def parse_oui_csv_text(text: str) -> dict[str, tuple[str, str]]:
    entries: dict[str, tuple[str, str]] = {}
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        assignment = (row.get("Assignment") or "").strip().upper()
        org_name = (row.get("Organization Name") or "").strip()
        if len(assignment) != _OUI_HEX_LENGTH or not _HEX_RE.match(assignment) or not org_name:
            continue
        entries[assignment] = (org_name, org_name)
    return entries


def parse_vendor_source(text: str, source_hint: str = "") -> dict[str, tuple[str, str]]:
    hint = source_hint.lower()
    if hint.endswith(".gz"):
        hint = hint[:-3]
    first_line = next((line.strip() for line in text.splitlines() if line.strip()), "")
    if hint.endswith(".csv") or first_line.lower().startswith("registry,assignment,organization"):
        return parse_oui_csv_text(text)
    return parse_manuf_text(text)


def _request_once(url: str, timeout: float) -> tuple[int, str | None, bytes]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in _ALLOWED_URL_SCHEMES or not parsed.hostname:
        raise ValueError(f"Unsupported URL: {url!r}")
    conn: http.client.HTTPConnection = (
        http.client.HTTPSConnection(parsed.hostname, parsed.port, timeout=timeout)
        if parsed.scheme == "https"
        else http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=timeout)
    )
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    with closing(conn):
        conn.request("GET", path, headers={"User-Agent": USER_AGENT})
        response = conn.getresponse()
        return response.status, response.getheader("Location"), response.read()


def _fetch_url_text(url: str, timeout: float) -> str:
    current = url
    for _ in range(_MAX_REDIRECTS + 1):
        status, location, body = _request_once(current, timeout=timeout)
        if status in _REDIRECT_STATUSES and location:
            current = urllib.parse.urljoin(current, location)
            continue
        if status != _HTTP_OK:
            raise OSError(f"HTTP {status} fetching {current}")
        return body.decode("utf-8", errors="replace")
    raise OSError(f"Too many redirects fetching {url}")


def _read_local_source_text(path: Path) -> str:
    if path.suffix.lower() == ".gz":
        with gzip.open(path, mode="rt", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    return path.read_text(encoding="utf-8", errors="replace")


def _load_source_text(source: str, timeout: float) -> tuple[str, bool]:
    if source.startswith(("http://", "https://")):
        return _fetch_url_text(source, timeout=timeout), True
    return _read_local_source_text(Path(source)), False


def build_vendors_sqlite(
    entries: dict[str, tuple[str, str]],
    output_path: Path,
    source_label: str,
    min_entries: int = 1,
) -> int:
    if len(entries) < min_entries:
        raise ValueError(f"Expected at least {min_entries} vendor entries, found {len(entries)}")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{output_path.name}.",
        suffix=".tmp",
        dir=str(output_path.parent),
    )
    os.close(fd)
    tmp_path = Path(tmp_name)

    try:
        with closing(sqlite3.connect(str(tmp_path))) as conn:
            conn.execute(
                "CREATE TABLE vendors ("
                "prefix TEXT PRIMARY KEY, "
                "name TEXT NOT NULL, "
                "short_name TEXT NOT NULL"
                ") WITHOUT ROWID"
            )
            conn.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            conn.executemany(
                "INSERT INTO vendors (prefix, name, short_name) VALUES (?, ?, ?)",
                (
                    (prefix, full_name, short_name)
                    for prefix, (full_name, short_name) in entries.items()
                ),
            )
            built_at = datetime.now(timezone.utc).isoformat()
            conn.executemany(
                "INSERT INTO metadata (key, value) VALUES (?, ?)",
                [
                    ("source", source_label),
                    ("built_at", built_at),
                    ("entry_count", str(len(entries))),
                ],
            )
            conn.commit()
        os.replace(tmp_path, output_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise

    return len(entries)


def build_from_bundled_snapshot(output_path: Path | None = None) -> tuple[Path, int, str]:
    snapshot = bundled_manuf_path()
    if not snapshot.exists():
        raise FileNotFoundError(f"Bundled vendor snapshot not found at {snapshot}")
    target = output_path if output_path is not None else runtime_path("data", "vendors.sqlite")
    text = _read_local_source_text(snapshot)
    entries = parse_vendor_source(text, source_hint=str(snapshot))
    count = build_vendors_sqlite(
        entries, target, source_label="bundled:data/manuf.gz", min_entries=1
    )
    return target, count, "bundled:data/manuf.gz"


def ensure_vendor_database(output_path: Path | None = None) -> Path | None:
    target = output_path if output_path is not None else runtime_path("data", "vendors.sqlite")
    if target.exists():
        return target
    bundled_db = resource_path("data", "vendors.sqlite")
    if output_path is None and bundled_db.exists():
        return bundled_db
    if not bundled_manuf_path().exists():
        return None
    try:
        built_path, _, _ = build_from_bundled_snapshot(output_path=target)
    except (OSError, ValueError, sqlite3.Error):
        return None
    return built_path


def _try_remote_source(url: str, target: Path, timeout: float) -> tuple[int | None, str | None]:
    try:
        text = _fetch_url_text(url, timeout=timeout)
        entries = parse_vendor_source(text, source_hint=url)
        count = build_vendors_sqlite(
            entries,
            target,
            source_label=url,
            min_entries=_MIN_REMOTE_ENTRIES,
        )
    except (OSError, ValueError) as exc:
        return None, f"{url}: {exc}"
    return count, None


def update_vendor_database(
    output_path: Path | None = None,
    source: str | None = None,
    timeout: float = 30.0,
) -> tuple[Path, int, str]:
    target = output_path if output_path is not None else runtime_path("data", "vendors.sqlite")
    if source is not None:
        text, is_remote = _load_source_text(source, timeout=timeout)
        entries = parse_vendor_source(text, source_hint=source)
        min_entries = _MIN_REMOTE_ENTRIES if is_remote else 1
        count = build_vendors_sqlite(entries, target, source_label=source, min_entries=min_entries)
        return target, count, source

    errors: list[str] = []
    for candidate_url in (WIRESHARK_MANUF_URL, IEEE_OUI_CSV_URL):
        remote_count, error = _try_remote_source(candidate_url, target, timeout)
        if remote_count is not None:
            return target, remote_count, candidate_url
        if error is not None:
            errors.append(error)

    if bundled_manuf_path().exists():
        return build_from_bundled_snapshot(output_path=target)

    raise RuntimeError("Failed to download vendor database: " + "; ".join(errors))
