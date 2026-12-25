"""Network topology graph built from a discovery summary, rendered as a tree or HTML map."""

from __future__ import annotations

import ipaddress
from html import escape

import networkx as nx
from pyvis.network import Network
from rich import print as rich_print
from rich.tree import Tree

from ..backend.json_types import JsonDict, as_dict_list
from ..backend.netaddr import DEFAULT_ROUTE_NETWORK

_HOST_NODE = "Host"
_SUBNET_STYLE = {"type": "subnet", "shape": "database", "color": "#2ecc71", "size": 25}


def _html(value: object) -> str:
    return escape(str(value), quote=True)


class TopologyManager:
    def __init__(self) -> None:
        self.graph: nx.Graph[str] = nx.Graph()

    def build_from_discovery(self, discovery_summary: JsonDict) -> None:
        self.graph.add_node(
            _HOST_NODE, type="server", label="NetDocIT Host", shape="star", color="#e74c3c", size=30
        )
        self._add_interfaces(discovery_summary)
        self._add_subnets(discovery_summary.get("subnets", []))
        self._add_devices(discovery_summary)
        self._add_placements(discovery_summary.get("asset_placements", []))

    # ---- graph construction ------------------------------------------------

    def _add_interfaces(self, summary: JsonDict) -> None:
        subnets = summary.get("subnets", [])
        for iface in summary.get("interfaces", []):
            iface_id = f"iface:{iface['name']}"
            self.graph.add_node(
                iface_id,
                type="interface",
                label=f"{iface['name']}\n{iface['ipv4'] or 'No IP'}",
                shape="dot",
                color="#3498db",
                size=21,
            )
            self.graph.add_edge(_HOST_NODE, iface_id)
            for route in summary.get("routes", []):
                if (
                    route["interface"] == iface["name"]
                    and route["network"] != DEFAULT_ROUTE_NETWORK
                ):
                    self._add_routed_subnet(iface_id, route["network"], subnets)

    def _add_routed_subnet(self, iface_id: str, network: str, subnets: list[JsonDict]) -> None:
        tag, cidr = "Unlabeled", ""
        for subnet in subnets:
            if subnet["cidr"].split("/")[0] == network:
                tag, cidr = subnet["tag"], subnet["cidr"]
                break
        subnet_id = f"subnet:{network}"
        self.graph.add_node(subnet_id, label=f"{tag}\n{network}", cidr=cidr, **_SUBNET_STYLE)
        self.graph.add_edge(iface_id, subnet_id)

    def _add_subnets(self, subnets: list[object]) -> None:
        for subnet in as_dict_list(subnets):
            cidr = subnet.get("cidr")
            subnet_id = f"subnet:{cidr}"
            if cidr and subnet_id not in self.graph.nodes:
                label = f"{subnet.get('tag', 'Unlabeled')}\n{cidr}"
                self.graph.add_node(subnet_id, label=label, cidr=cidr, **_SUBNET_STYLE)

    def _subnet_nodes(self) -> dict[str, str]:
        """``{cidr: node_id}`` for every subnet node that carries a CIDR."""
        return {
            data["cidr"]: node
            for node, data in self.graph.nodes(data=True)
            if data.get("type") == "subnet" and data.get("cidr")
        }

    def _parent_subnet(self, ip: str) -> str | None:
        """First subnet node (in graph order) containing ``ip``; ``None`` on no match or bad input."""
        try:
            address = ipaddress.ip_address(ip)
            for node, data in self.graph.nodes(data=True):
                cidr = data.get("cidr") if data.get("type") == "subnet" else None
                if cidr and address in ipaddress.ip_network(cidr):
                    return node
        except ValueError:
            return None
        return None

    def _add_devices(self, summary: JsonDict) -> None:
        devices = {device["ip"]: device for device in summary.get("scan_data", [])}
        for key in ("host_data", "snmp_data"):
            for enrichment in summary.get(key, []):
                if enrichment["ip"] in devices:
                    devices[enrichment["ip"]].update(enrichment)

        for ip, device in devices.items():
            parent = self._parent_subnet(ip)
            if parent:
                self._add_device(ip, device, parent)

    def _add_device(self, ip: str, device: JsonDict, parent: str) -> None:
        is_windows = "Windows" in device.get("os", "")
        label = device.get("hostname", ip)
        self.graph.add_node(
            f"dev:{ip}",
            type="device",
            label=ip if label == "Active-Host" else label,
            shape="box" if is_windows else "triangle",
            color="#9b59b6" if is_windows else "#f1c40f",
            title=(
                f"IP: {_html(ip)}<br>MAC: {_html(device.get('mac', 'Unknown'))}<br>"
                f"Vendor: {_html(device.get('vendor', 'Unknown'))}<br>"
                f"OS: {_html(device.get('os', 'Unknown'))}"
            ),
            size=15,
        )
        self.graph.add_edge(parent, f"dev:{ip}")

    def _add_placements(self, placements: list[object]) -> None:
        subnet_nodes = self._subnet_nodes()
        for placement in as_dict_list(placements):
            asset_id = f"asset:{placement.get('canonical_asset_id')}"
            label = placement.get("label") or placement.get("canonical_key") or asset_id
            state = placement.get("state", "certain")
            self.graph.add_node(
                asset_id,
                type="asset",
                label=label,
                shape="ellipse",
                color="#8e44ad" if state == "certain" else "#d35400",
                placement_state=state,
                title=f"Asset: {_html(label)}<br>State: {_html(state)}",
            )
            primary = placement.get("primary")
            edges = [("primary", primary)] if isinstance(primary, dict) else []
            edges += [("alternate", alt) for alt in as_dict_list(placement.get("alternates", []))]
            for kind, target in edges:
                node = subnet_nodes.get(str(target.get("subnet_cidr")))
                if node:
                    self.graph.add_edge(
                        node,
                        asset_id,
                        placement_kind=kind,
                        dashes=kind == "alternate",
                        style="dashed" if kind == "alternate" else "solid",
                        label=target.get("rationale", ""),
                    )

    # ---- rendering -----------------------------------------------------------

    def display_tui(self) -> None:
        tree = Tree("[bold cyan]Network Discovery Tree[/bold cyan]")
        for iface in self.graph.neighbors(_HOST_NODE):
            branch = tree.add(
                f"[bold green]Interface:[/bold green] {self.graph.nodes[iface].get('label', iface)}"
            )
            for subnet in self.graph.neighbors(iface):
                if subnet != _HOST_NODE:
                    label = self.graph.nodes[subnet].get("label", subnet)
                    branch.add(f"[bold yellow]Subnet:[/bold yellow] {label}")
        rich_print(tree)

    def save_html_map(self, output_path: str = "index.html") -> None:
        net = Network(
            notebook=False,
            directed=False,
            heading="NetDocIT Topology",
            height="800px",
            width="100%",
        )
        net.repulsion(
            node_distance=150,
            central_gravity=0.33,
            spring_length=210,
            spring_strength=0.06,
            damping=0.09,
        )
        net.from_nx(self.graph)
        net.save_graph(output_path)
