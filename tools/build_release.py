from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
from collections.abc import Sequence
from contextlib import closing
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
WINDOWS_ARTIFACT = "NetDocIT-windows-x64.exe"
LINUX_ARTIFACT = "netdocit-linux-x64.tar.gz"
LINUX_BINARY_NAME = "netdocit"
CHECKSUMS_FILENAME = "SHA256SUMS.txt"
_CHUNK_SIZE = 65536
_EXECUTABLE_MODE = 0o755
_SMOKE_TIMEOUT_S = 120


def pyinstaller_data_args(vendor_db: Path, *, platform_name: str) -> list[str]:
    is_windows = platform_name.startswith("win")
    separator = ";" if is_windows else ":"
    entries = [
        (ROOT / "data" / "manuf.gz", "data"),
        (vendor_db, "data"),
        (ROOT / "src" / "presentation" / "templates", "src/presentation/templates"),
        (ROOT / "src" / "presentation" / "web" / "dashboard.html", "src/presentation/web"),
    ]
    if is_windows:
        entries.append((ROOT / "src" / "backend" / "scripts", "src/backend/scripts"))
    args: list[str] = []
    for source, destination in entries:
        args.extend(["--add-data", f"{source}{separator}{destination}"])
    return args


def stage_vendor_db(staging_dir: Path) -> Path:
    vendor_db = staging_dir / "vendors.sqlite"
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "tools" / "build_vendors_db.py"),
            "--source",
            str(ROOT / "data" / "manuf.gz"),
            "--output",
            str(vendor_db),
        ],
        check=True,
    )
    return vendor_db


def _package_linux_tarball(binary: Path, archive_path: Path) -> None:
    binary.chmod(_EXECUTABLE_MODE)
    with tarfile.open(archive_path, "w:gz") as archive:
        info = archive.gettarinfo(str(binary), arcname=LINUX_BINARY_NAME)
        info.mode = _EXECUTABLE_MODE
        with binary.open("rb") as handle:
            archive.addfile(info, handle)


def build_binary(output_dir: Path, *, target: str, binary_name: str | None = None) -> Path:
    if target not in {"windows", "linux"}:
        raise ValueError(f"Unsupported build target: {target}")
    output_dir.mkdir(parents=True, exist_ok=True)
    exe_stem = "NetDocIT" if target == "windows" else LINUX_BINARY_NAME
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        vendor_db = stage_vendor_db(tmp_path / "stage")
        pyi_dist = tmp_path / "dist"
        cmd = [
            sys.executable,
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--clean",
            "--onefile",
            "--name",
            exe_stem,
            "--distpath",
            str(pyi_dist),
            "--workpath",
            str(tmp_path / "work"),
            "--specpath",
            str(tmp_path / "spec"),
            "--hidden-import",
            "pyvis.network",
            "--collect-data",
            "pyvis",
            "--collect-data",
            "textual",
            "--collect-submodules",
            "textual.widgets",
            *pyinstaller_data_args(vendor_db, platform_name=target),
            str(ROOT / "main.py"),
        ]
        subprocess.run(cmd, check=True)
        if target == "windows":
            destination = output_dir / (binary_name or WINDOWS_ARTIFACT)
            shutil.copy2(pyi_dist / f"{exe_stem}.exe", destination)
            return destination
        destination = output_dir / (binary_name or LINUX_ARTIFACT)
        _package_linux_tarball(pyi_dist / exe_stem, destination)
        return destination


def _extract_safe_member(archive: tarfile.TarFile, work_dir: Path) -> Path:
    for member in archive.getmembers():
        member_path = PurePosixPath(member.name)
        if member_path.is_absolute() or ".." in member_path.parts:
            raise ValueError(f"Unsafe archive member path: {member.name}")
        if member.isfile() and member_path.parts in {
            (LINUX_BINARY_NAME,),
            (".", LINUX_BINARY_NAME),
        }:
            extracted = archive.extractfile(member)
            if extracted is None:
                raise ValueError(f"Unable to read archive member: {member.name}")
            destination = work_dir / LINUX_BINARY_NAME
            with extracted, destination.open("wb") as handle:
                shutil.copyfileobj(extracted, handle)
            destination.chmod(_EXECUTABLE_MODE)
            return destination
    raise ValueError(f"Archive does not contain executable {LINUX_BINARY_NAME}")


def prepare_artifact_for_smoke_test(artifact: Path, work_dir: Path) -> Path:
    if artifact.name.endswith(".tar.gz"):
        with tarfile.open(artifact, "r:gz") as archive:
            return _extract_safe_member(archive, work_dir)
    destination = work_dir / artifact.name
    shutil.copy2(artifact, destination)
    return destination


def seed_fixture_db(db_path: Path) -> None:
    with closing(sqlite3.connect(db_path)) as conn:
        conn.execute(
            "INSERT INTO interfaces (name, description, ipv4, ipv6, mac) VALUES (?, ?, ?, ?, ?)",
            ("eth0", "Smoke Interface", "192.0.2.1", None, "02:00:5E:00:00:01"),
        )
        conn.execute(
            "INSERT INTO routes (network, netmask, prefix_len, gateway, interface, local_addr) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                "192.0.2.0",
                "255.255.255.0",
                "24",
                str(ipaddress.IPv4Address(0)),
                "eth0",
                "192.0.2.1",
            ),
        )
        conn.execute(
            "INSERT INTO subnets (cidr, tag) VALUES (?, ?)",
            ("192.0.2.0/24", "Smoke Lab"),
        )
        conn.execute(
            "INSERT INTO devices (ip, mac, hostname, os, vendor) VALUES (?, ?, ?, ?, ?)",
            ("192.0.2.10", "02:00:5E:00:00:10", "smoke-host", "Linux", "SmokeVendor"),
        )
        conn.commit()


def _run_checked(args: Sequence[str], cwd: Path) -> None:
    subprocess.run(args, cwd=cwd, check=True, timeout=_SMOKE_TIMEOUT_S)


def smoke_test_executable(executable: Path, work_dir: Path) -> None:
    _run_checked([str(executable), "--help"], work_dir)
    _run_checked([str(executable), "--version"], work_dir)
    _run_checked([str(executable), "logs"], work_dir)
    db_path = work_dir / "data" / "netdocit.sqlite"
    if not db_path.is_file():
        raise RuntimeError(f"Expected initialized database at {db_path}")
    seed_fixture_db(db_path)
    _run_checked([str(executable), "report"], work_dir)
    for filename in ("REPORT.md", "inventory.html"):
        output = work_dir / filename
        if not output.is_file():
            raise RuntimeError(f"Missing expected report output: {filename}")
        content = output.read_text(encoding="utf-8")
        if "192.0.2.10" not in content or "smoke-host" not in content:
            raise RuntimeError(f"Fixture device missing from {filename}")
    inventory_json = work_dir / "inventory.json"
    if not inventory_json.is_file():
        raise RuntimeError("Missing expected report output: inventory.json")
    payload = json.loads(inventory_json.read_text(encoding="utf-8"))
    if payload.get("device_count") != 1 or payload.get("subnet_count") != 1:
        raise RuntimeError(f"Unexpected inventory.json counts: {payload}")
    _run_checked([str(executable), "map", "--quiet"], work_dir)
    topology = work_dir / "topology.html"
    if not topology.is_file():
        raise RuntimeError("Missing expected topology.html output")
    if "NetDocIT Topology" not in topology.read_text(encoding="utf-8"):
        raise RuntimeError("Generated topology.html did not contain expected heading")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def write_checksums(directory: Path, output_path: Path | None = None) -> Path:
    files = sorted(
        (
            entry
            for entry in directory.iterdir()
            if entry.is_file() and entry.name != CHECKSUMS_FILENAME
        ),
        key=lambda item: item.name,
    )
    if not files:
        raise ValueError(f"No release artifacts found in {directory}")
    lines = [f"{sha256_file(entry)}  {entry.name}" for entry in files]
    destination = output_path or (directory / CHECKSUMS_FILENAME)
    destination.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return destination


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build, smoke-test, and checksum NetDocIT releases"
    )
    subparsers = parser.add_subparsers(dest="action", required=True)

    build_parser = subparsers.add_parser("build")
    build_parser.add_argument("--target", choices=("windows", "linux"), required=True)
    build_parser.add_argument("--output-dir", type=Path, required=True)
    build_parser.add_argument("--name")

    smoke_parser = subparsers.add_parser("smoke-test")
    source_group = smoke_parser.add_mutually_exclusive_group(required=True)
    source_group.add_argument("--artifact", type=Path)
    source_group.add_argument("--command", type=Path)

    checksum_parser = subparsers.add_parser("checksums")
    checksum_parser.add_argument("--input-dir", type=Path, required=True)
    checksum_parser.add_argument("--output", type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.action == "build":
        built = build_binary(args.output_dir, target=args.target, binary_name=args.name)
        sys.stdout.write(f"Built {built}\n")
        return 0
    if args.action == "smoke-test":
        with tempfile.TemporaryDirectory() as tmp:
            work_dir = Path(tmp)
            if args.artifact is not None:
                executable = prepare_artifact_for_smoke_test(args.artifact.resolve(), work_dir)
            else:
                executable = args.command.resolve()
            smoke_test_executable(executable, work_dir)
        sys.stdout.write("Smoke test passed\n")
        return 0
    output = write_checksums(args.input_dir, args.output)
    sys.stdout.write(f"Wrote checksums to {output}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
