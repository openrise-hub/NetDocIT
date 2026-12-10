"""SNMP v2c polling of sysDescr/sysName with community-string rotation."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from .config_parser import load_config
from .json_types import JsonDict
from .secrets import resolve_snmp_credentials

try:
    from pysnmp import hlapi
except ImportError:
    hlapi = None

logger = logging.getLogger(__name__)

_OIDS = {"sysDescr": "1.3.6.1.2.1.1.1.0", "sysName": "1.3.6.1.2.1.1.5.0"}
_NETWORK_VENDORS = ("cisco", "juniper", "arista", "huawei", "mikrotik")
_DESCR_PREVIEW_CHARS = 80
_DETAILED_DESCR_CHARS = 10
# Community strings are credentials: explainability must never echo them.
_REDACTED_COMMUNITY = "community=<redacted>"


def _explain(descr: str, how: str) -> JsonDict:
    lowered = descr.lower()
    confidence = 0.5
    if any(vendor in lowered for vendor in _NETWORK_VENDORS):
        confidence = 0.9
    elif len(descr) > _DETAILED_DESCR_CHARS:
        confidence = 0.75
    why = f"SNMP sysDescr contains: {descr[:_DESCR_PREVIEW_CHARS]}" if descr else "sysDescr present"
    return {"why": why, "how": how, "confidence": confidence}


def _get_oid(get_cmd: Callable[..., Any], ip: str, community: str, oid: str) -> str | None:
    error_indication, error_status, _error_index, var_binds = next(
        get_cmd(
            hlapi.SnmpEngine(),
            hlapi.CommunityData(community),
            hlapi.UdpTransportTarget((ip, 161), timeout=0.5, retries=0),
            hlapi.ContextData(),
            hlapi.ObjectType(hlapi.ObjectIdentity(oid)),
        )
    )
    if error_indication or error_status:
        return None
    return str(var_binds[0][1])


def query_snmp(ip: str, community: str = "public") -> JsonDict | None:
    """Poll one host; returns ``None`` unless it answered sysDescr.

    The synchronous ``getCmd`` API only exists in pysnmp < 7. On newer releases this
    returns ``None`` for every host, so SNMP enrichment is effectively disabled.
    """
    get_cmd = getattr(hlapi, "getCmd", None)
    if get_cmd is None:
        return None

    results: JsonDict = {"ip": ip}
    for key, oid in _OIDS.items():
        try:
            value = _get_oid(get_cmd, ip, community, oid)
        except Exception:
            # pysnmp raises its own error hierarchy per request; one failed OID is not fatal.
            logger.debug("SNMP query for %s on %s failed", key, ip, exc_info=True)
            continue
        if value is not None:
            results[key] = value

    if "sysDescr" not in results:
        return None
    results["explainability"] = _explain(
        results["sysDescr"],
        f"snmp_engine.query_snmp({_REDACTED_COMMUNITY})->oids(sysDescr,sysName)",
    )
    return results


def scan_appliances(ips: list[str], communities: str | list[str] | None = None) -> list[JsonDict]:
    """Poll each IP with each community string until one answers."""
    if communities is None:
        communities, _ = resolve_snmp_credentials(override=None, config=load_config())
    elif isinstance(communities, str):
        communities = [communities]

    found: list[JsonDict] = []
    for ip in ips:
        for community in communities:
            result = query_snmp(ip, community)
            if not result:
                continue
            result.pop("community", None)
            if "explainability" not in result:
                result["explainability"] = _explain(
                    result.get("sysDescr") or "", f"snmp_engine.query_snmp({_REDACTED_COMMUNITY})"
                )
            explainability = result.get("explainability") or {}
            result["explainability"] = {
                "why": explainability.get("why"),
                "how": explainability.get("how"),
                "confidence": explainability.get("confidence", 0.0),
            }
            found.append(result)
            break
    return found
