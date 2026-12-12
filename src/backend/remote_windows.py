"""Identify Windows hosts without credentials: NetBIOS node status and the SMB2 NTLM challenge.

Returns ``host_enum.ps1``'s shape. NTLM reveals the NetBIOS name and the NT version and build,
not the edition or the hardware vendor, so ``os`` is a version family and ``vendor`` is left
to the MAC lookup. Keys that are unknown are omitted rather than set to ``None``, because
consumers merge these entries over the sweep results.
"""

from __future__ import annotations

import logging
import socket
import struct
import time
import uuid
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from .json_types import JsonDict

logger = logging.getLogger(__name__)

NBNS_PORT = 137
SMB_PORT = 445

_NBSTAT_NAME = b"\x20" + b"CK" + b"A" * 30 + b"\x00"
_NBSTAT_TYPE = 0x21
_NB_ENTRY_BYTES = 18
_NB_NAME_BYTES = 15
_NB_GROUP_FLAG = 0x8000
_NB_WORKSTATION_SUFFIX = 0x00
_DNS_HEADER_BYTES = 12
_DNS_POINTER_MASK = 0xC0
_RR_FIXED_BYTES = 10
_UDP_BUFFER = 2048

_SMB2_MAGIC = b"\xfeSMB"
_SMB2_HEADER_BYTES = 64
_SMB2_NEGOTIATE = 0
_SMB2_SESSION_SETUP = 1
_SMB2_DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302)
_SMB_MAX_MESSAGE = 65536
_NETBIOS_HEADER_BYTES = 4

_NTLM_SIGNATURE = b"NTLMSSP\x00"
_NTLM_CHALLENGE = _NTLM_SIGNATURE + struct.pack("<I", 2)
_NTLM_CHALLENGE_MIN_BYTES = 48
_NTLM_VERSION_END = 56
_NTLM_NEGOTIATE_UNICODE = 0x00000001
_NTLM_NEGOTIATE_OEM = 0x00000002
_NTLM_REQUEST_TARGET = 0x00000004
_NTLM_NEGOTIATE_NTLM = 0x00000200
_NTLM_NEGOTIATE_ALWAYS_SIGN = 0x00008000
_NTLM_NEGOTIATE_EXTENDED_SESSIONSECURITY = 0x00080000
_NTLM_NEGOTIATE_TARGET_INFO = 0x00800000
_NTLM_NEGOTIATE_VERSION = 0x02000000
_NTLM_NEGOTIATE_128 = 0x20000000
_NTLM_NEGOTIATE_56 = 0x80000000
_NTLM_FLAGS = (
    _NTLM_NEGOTIATE_UNICODE
    | _NTLM_NEGOTIATE_OEM
    | _NTLM_REQUEST_TARGET
    | _NTLM_NEGOTIATE_NTLM
    | _NTLM_NEGOTIATE_ALWAYS_SIGN
    | _NTLM_NEGOTIATE_EXTENDED_SESSIONSECURITY
    | _NTLM_NEGOTIATE_TARGET_INFO
    | _NTLM_NEGOTIATE_VERSION
    | _NTLM_NEGOTIATE_128
    | _NTLM_NEGOTIATE_56
)
_AV_EOL = 0
_AV_NB_COMPUTER = 1
_AV_NB_DOMAIN = 2
_AV_PAIR_HEADER_BYTES = 4

_OID_SPNEGO = bytes.fromhex("06062b0601050502")
_OID_NTLMSSP = bytes.fromhex("060a2b06010401823702020a")
_DER_SHORT_LENGTH = 0x80
_DER_ONE_BYTE_LENGTH = 0x100

_SMB_WORKERS = 32
_MAX_PROBE_TIMEOUT_S = 2.0
_NBSTAT_SHARE = 0.4
_SERVER_2022_BUILD = 20348
_WINDOWS_11_FIRST_BUILD = 22000
_WINDOWS_NAMES = {
    (6, 0): "Windows Vista / Server 2008",
    (6, 1): "Windows 7 / Server 2008 R2",
    (6, 2): "Windows 8 / Server 2012",
    (6, 3): "Windows 8.1 / Server 2012 R2",
}


@dataclass(frozen=True, slots=True)
class NtlmInfo:
    computer: str | None
    domain: str | None
    version: tuple[int, int, int] | None


def nbstat_request(transaction_id: int) -> bytes:
    header = struct.pack("!HHHHHH", transaction_id & 0xFFFF, 0, 1, 0, 0, 0)
    return header + _NBSTAT_NAME + struct.pack("!HH", _NBSTAT_TYPE, 1)


def _skip_name(data: bytes, offset: int) -> int:
    while offset < len(data):
        length = data[offset]
        if length & _DNS_POINTER_MASK == _DNS_POINTER_MASK:
            return offset + 2
        if length == 0:
            return offset + 1
        offset += 1 + length
    raise ValueError("truncated name")


def parse_nbstat_response(data: bytes) -> str | None:
    """Workstation (unique ``<00>``) name from a node status response."""
    try:
        offset = _skip_name(data, _DNS_HEADER_BYTES) + _RR_FIXED_BYTES
        count = data[offset]
    except (ValueError, IndexError):
        return None
    for index in range(count):
        start = offset + 1 + index * _NB_ENTRY_BYTES
        entry = data[start : start + _NB_ENTRY_BYTES]
        if len(entry) < _NB_ENTRY_BYTES:
            return None
        (flags,) = struct.unpack_from("!H", entry, _NB_NAME_BYTES + 1)
        if entry[_NB_NAME_BYTES] == _NB_WORKSTATION_SUFFIX and not flags & _NB_GROUP_FLAG:
            return entry[:_NB_NAME_BYTES].decode("latin-1").rstrip() or None
    return None


def _send_datagram(sock: socket.socket, packet: bytes, ip: str) -> None:
    try:
        sock.sendto(packet, (ip, NBNS_PORT))
    except OSError:
        logger.debug("NBSTAT query to %s not sent", ip, exc_info=True)


def query_netbios_names(ips: list[str], timeout_s: float) -> dict[str, str]:
    """``{ip: workstation name}`` for hosts that answer a NetBIOS node status query."""
    names: dict[str, str] = {}
    wanted = set(ips)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout_s)
        for transaction_id, ip in enumerate(ips):
            _send_datagram(sock, nbstat_request(transaction_id), ip)
        deadline = time.monotonic() + timeout_s
        while len(names) < len(wanted) and (remaining := deadline - time.monotonic()) > 0:
            sock.settimeout(remaining)
            try:
                data, (source, _port) = sock.recvfrom(_UDP_BUFFER)
            except OSError:
                break
            name = parse_nbstat_response(data) if source in wanted else None
            if name:
                names[source] = name
    return names


def _der(tag: int, content: bytes) -> bytes:
    size = len(content)
    if size < _DER_SHORT_LENGTH:
        length = bytes([size])
    elif size < _DER_ONE_BYTE_LENGTH:
        length = bytes([0x81, size])
    else:
        length = bytes([0x82]) + struct.pack("!H", size)
    return bytes([tag]) + length + content


def ntlm_negotiate_token() -> bytes:
    """SPNEGO ``NegTokenInit`` carrying an NTLM ``NEGOTIATE_MESSAGE``."""
    ntlm = (
        _NTLM_SIGNATURE
        + struct.pack("<II", 1, _NTLM_FLAGS)
        + bytes(16)
        + struct.pack("<BBH3xB", 10, 0, 0, 15)
    )
    mech_types = _der(0xA0, _der(0x30, _OID_NTLMSSP))
    mech_token = _der(0xA2, _der(0x04, ntlm))
    return _der(0x60, _OID_SPNEGO + _der(0xA0, _der(0x30, mech_types + mech_token)))


def _smb2_message(command: int, message_id: int, body: bytes) -> bytes:
    header = struct.pack(
        "<4sHHIHHIIQIIQ16s",
        _SMB2_MAGIC,
        _SMB2_HEADER_BYTES,
        0,
        0,
        command,
        1,
        0,
        0,
        message_id,
        0,
        0,
        0,
        bytes(16),
    )
    payload = header + body
    return struct.pack("!I", len(payload)) + payload


def smb2_negotiate_request() -> bytes:
    body = struct.pack(
        "<HHHHI16sQ", 36, len(_SMB2_DIALECTS), 1, 0, 0, uuid.uuid4().bytes, 0
    ) + struct.pack(f"<{len(_SMB2_DIALECTS)}H", *_SMB2_DIALECTS)
    return _smb2_message(_SMB2_NEGOTIATE, 0, body)


def smb2_session_setup_request() -> bytes:
    token = ntlm_negotiate_token()
    offset = _SMB2_HEADER_BYTES + 24
    body = struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, offset, len(token), 0) + token
    return _smb2_message(_SMB2_SESSION_SETUP, 1, body)


def _parse_av_pairs(target_info: bytes) -> dict[int, str]:
    pairs: dict[int, str] = {}
    pos = 0
    while pos + _AV_PAIR_HEADER_BYTES <= len(target_info):
        av_id, av_len = struct.unpack_from("<HH", target_info, pos)
        if av_id == _AV_EOL:
            break
        value = target_info[pos + _AV_PAIR_HEADER_BYTES : pos + _AV_PAIR_HEADER_BYTES + av_len]
        pairs[av_id] = value.decode("utf-16-le", errors="replace")
        pos += _AV_PAIR_HEADER_BYTES + av_len
    return pairs


def parse_ntlm_challenge(message: bytes) -> NtlmInfo | None:
    """Names and version from an NTLM ``CHALLENGE_MESSAGE`` found anywhere in *message*."""
    start = message.find(_NTLM_CHALLENGE)
    if start < 0:
        return None
    challenge = message[start:]
    if len(challenge) < _NTLM_CHALLENGE_MIN_BYTES:
        return None
    (flags,) = struct.unpack_from("<I", challenge, 20)
    info_len, _max_len, info_offset = struct.unpack_from("<HHI", challenge, 40)
    pairs = _parse_av_pairs(challenge[info_offset : info_offset + info_len])
    version = None
    if flags & _NTLM_NEGOTIATE_VERSION and len(challenge) >= _NTLM_VERSION_END:
        version = struct.unpack_from("<BBH", challenge, _NTLM_CHALLENGE_MIN_BYTES)
    return NtlmInfo(pairs.get(_AV_NB_COMPUTER), pairs.get(_AV_NB_DOMAIN), version)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("connection closed mid-message")
        data += chunk
    return data


def _recv_smb_message(sock: socket.socket) -> bytes:
    size = int.from_bytes(_recv_exact(sock, _NETBIOS_HEADER_BYTES)[1:], "big")
    if size > _SMB_MAX_MESSAGE:
        raise ConnectionError("SMB message too large")
    return _recv_exact(sock, size)


def query_ntlm_info(ip: str, timeout_s: float) -> NtlmInfo | None:
    """Ask the SMB server on *ip* for an NTLM challenge; no credentials are sent."""
    try:
        with socket.create_connection((ip, SMB_PORT), timeout=timeout_s) as sock:
            sock.sendall(smb2_negotiate_request())
            if not _recv_smb_message(sock).startswith(_SMB2_MAGIC):
                return None
            sock.sendall(smb2_session_setup_request())
            return parse_ntlm_challenge(_recv_smb_message(sock))
    except (OSError, struct.error):
        return None


def windows_family(major: int, minor: int, build: int) -> str:
    if (major, minor) in _WINDOWS_NAMES:
        return _WINDOWS_NAMES[(major, minor)]
    if (major, minor) != (10, 0):
        return f"Windows NT {major}.{minor}"
    if build == _SERVER_2022_BUILD:
        return "Windows Server 2022"
    if build >= _WINDOWS_11_FIRST_BUILD:
        return "Windows 11 / Server 2025"
    return "Windows 10 / Server 2016-2019"


def host_entry(ip: str, ntlm: NtlmInfo | None, netbios_name: str | None) -> JsonDict | None:
    """Samba reports build 0, so only a non-zero build is taken as a Windows host."""
    entry: JsonDict = {"ip": ip}
    hostname = (ntlm.computer if ntlm else None) or netbios_name
    if hostname:
        entry["hostname"] = hostname
    if ntlm and ntlm.version and ntlm.version[2] > 0:
        major, minor, build = ntlm.version
        entry["os"] = windows_family(major, minor, build)
        entry["build"] = f"{major}.{minor}.{build}"
    return entry if len(entry) > 1 else None


def identify_hosts(ips: Iterable[str], timeout_seconds: float) -> list[JsonDict]:
    """``host_enum`` results for *ips*, within roughly *timeout_seconds*."""
    targets = list(dict.fromkeys(ips))
    if not targets:
        return []
    probe_timeout = min(_MAX_PROBE_TIMEOUT_S, max(0.1, timeout_seconds * _NBSTAT_SHARE))
    try:
        names = query_netbios_names(targets, probe_timeout)
    except OSError:
        names = {}
    with ThreadPoolExecutor(max_workers=min(_SMB_WORKERS, len(targets))) as executor:
        answers = executor.map(lambda ip: query_ntlm_info(ip, probe_timeout), targets)
        ntlm = dict(zip(targets, answers, strict=True))
    entries = (host_entry(ip, ntlm[ip], names.get(ip)) for ip in targets)
    return [entry for entry in entries if entry is not None]
