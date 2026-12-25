"""Markdown, HTML, and JSON inventory report writers."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import datetime
from typing import TypedDict

from jinja2 import Environment, FileSystemLoader, select_autoescape
from typing_extensions import Unpack

from ..backend.json_types import JsonDict
from ..backend.runtime_paths import resource_path
from .export_schema import build_export_package

DeviceRows = Sequence[Sequence[object]]


class RunMetadata(TypedDict, total=False):
    provenance: JsonDict | None
    health_report: JsonDict | None
    drift_report: JsonDict | None


def _timestamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _md_cell(value: object) -> str:
    return str(value).replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def _embedded_json(value: JsonDict | None) -> str:
    if value is None:
        return "{}"
    serialized = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return (
        serialized.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


class MarkdownGenerator:
    def __init__(self) -> None:
        self.content: list[str] = []

    def add_header(self, title: str, level: int = 1) -> None:
        self.content.append(f"{'#' * level} {title}\n")

    def add_summary_section(self, subnet_count: int, device_stats: dict[str, int]) -> None:
        self.add_header("Network Discovery Report", 1)
        self.content.extend(
            [
                f"**Generated:** {_timestamp()}\n",
                "## Summary",
                f"- **Subnets Tracked:** {subnet_count}",
                f"- **Windows Hosts:** {device_stats['windows']}",
                f"- **Network Appliances:** {device_stats['appliances']}\n",
            ]
        )

    def add_device_table(self, devices: DeviceRows) -> None:
        self.add_header("Active Device Inventory", 2)
        self.content.append("| IP Address | Hostname | Manufacturer | OS / Type | MAC Address |")
        self.content.append("|------------|----------|--------------|-----------|-------------|")
        for ip, mac, host, os_val, vendor in devices:
            self.content.append(
                f"| {_md_cell(ip)} | {_md_cell(host)} | {_md_cell(vendor)} | "
                f"{_md_cell(os_val)} | {_md_cell(mac)} |"
            )
        self.content.append("")

    def add_drift_section(self, drift_report: JsonDict | None) -> None:
        if not drift_report:
            return
        self.add_header("Delta And Drift", 2)
        summary = drift_report.get("summary", {})
        self.content.extend(
            [
                f"- **Added:** {summary.get('added', 0)}",
                f"- **Removed:** {summary.get('removed', 0)}",
                f"- **Modified:** {summary.get('modified', 0)}",
                "",
            ]
        )

    def save(self, filename: str = "REPORT.md") -> None:
        with open(filename, "w", encoding="utf-8") as handle:
            handle.write("\n".join(self.content))

    def save_html(
        self,
        subnet_count: int,
        dev_stats: dict[str, int],
        devices: DeviceRows,
        filename: str = "inventory.html",
        **metadata: Unpack[RunMetadata],
    ) -> None:
        env = Environment(
            loader=FileSystemLoader(resource_path("src", "presentation", "templates")),
            autoescape=select_autoescape(["html"]),
        )
        output = env.get_template("inventory.html").render(
            timestamp=_timestamp(),
            subnet_count=subnet_count,
            windows_count=dev_stats["windows"],
            appliance_count=dev_stats["appliances"],
            devices=devices,
            provenance_json=_embedded_json(metadata.get("provenance")),
            health_json=_embedded_json(metadata.get("health_report")),
            drift_json=_embedded_json(metadata.get("drift_report")),
        )
        with open(filename, "w", encoding="utf-8") as handle:
            handle.write(output)

    def save_json(
        self,
        discovery: JsonDict,
        devices: DeviceRows,
        dev_stats: dict[str, int],
        filename: str = "inventory.json",
        topology: JsonDict | None = None,
    ) -> None:
        package = build_export_package(
            discovery=discovery, devices=list(devices), device_stats=dev_stats, topology=topology
        )
        with open(filename, "w", encoding="utf-8") as handle:
            json.dump(package, handle, ensure_ascii=False, indent=2)
