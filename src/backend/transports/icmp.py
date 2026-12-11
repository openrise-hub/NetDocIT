"""Batch ICMP echo scanner.

Pings IP lists from one socket instead of spawning a subprocess per target, which
delivers performance on par with native tools like Advanced IP Scanner (sub-second
for a /24 subnet). Transports, in order of preference:

* ``raw``: ``SOCK_RAW`` (administrator on Windows, root or ``CAP_NET_RAW`` on Linux).
* ``dgram``: Linux unprivileged ICMP sockets (``SOCK_DGRAM``), allowed when the user's
  group is inside ``net.ipv4.ping_group_range``.
* ``subprocess``: the system ``ping`` command, one process per host (slowest).
"""

from __future__ import annotations

import math
import os
import select
import socket
import struct
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Literal

from ..host_os import host_os

ICMP_ECHO_REQUEST = 8
ICMP_ECHO_REPLY = 0
ICMP_DEFAULT_TIMEOUT_MS = 500
ICMP_DEFAULT_CONCURRENCY = 128

_MAX_SEQUENCE = 0xFFFF
_IP_HEADER_BYTES = 20
_ICMP_HEADER_BYTES = 8
_TIMESTAMP = struct.Struct("!d")
_RECEIVE_GRACE_S = 2.0
_SELECT_INTERVAL_S = 0.1
_SUBPROCESS_GRACE_S = 2.0
_SEND_ATTEMPTS = 5
_SEND_WAIT_S = 1.0

PingResults = dict[str, float | None]
Transport = Literal["raw", "dgram", "subprocess"]


def _checksum(data: bytes) -> int:
    """16-bit one's complement checksum (RFC 792)."""
    if len(data) & 1:
        data += b"\x00"
    total = sum((data[i] << 8) + data[i + 1] for i in range(0, len(data), 2))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return (~total) & 0xFFFF


def _build_echo_request(seq: int, identifier: int = 0) -> bytes:
    """Assemble an ICMP echo request (type=8, code=0)."""
    payload = _TIMESTAMP.pack(time.time())
    header = struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, 0, identifier, seq)
    csum = _checksum(header + payload)
    return struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, csum, identifier, seq) + payload


def _parse_reply(
    data: bytes, identifier: int | None, offset: int = _IP_HEADER_BYTES
) -> tuple[int, float] | None:
    """``(sequence, sent_timestamp)`` for an echo reply addressed to us, else ``None``.

    Raw sockets deliver the IP header first (``offset`` 20) and every ICMP packet on the
    host, so the identifier must match. Linux datagram sockets deliver only the ICMP
    message (``offset`` 0) for this socket, with an identifier chosen by the kernel
    (``identifier`` ``None``).
    """
    icmp = data[offset:]
    if len(icmp) < _ICMP_HEADER_BYTES or icmp[0] != ICMP_ECHO_REPLY:
        return None
    if identifier is not None and (icmp[4] << 8) + icmp[5] != identifier:
        return None
    sequence = (icmp[6] << 8) + icmp[7]
    timestamp = icmp[_ICMP_HEADER_BYTES : _ICMP_HEADER_BYTES + _TIMESTAMP.size]
    sent = _TIMESTAMP.unpack(timestamp)[0] if len(timestamp) == _TIMESTAMP.size else 0.0
    return sequence, sent


def _raw_socket_available() -> bool:
    """Return *True* if the process can open a raw ICMP socket."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP):
            return True
    except OSError:
        return False


def _dgram_socket_available() -> bool:
    """Return *True* if Linux allows this user an unprivileged ICMP datagram socket."""
    if host_os() != "linux":
        return False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP):
            return True
    except OSError:
        return False


def _ping_command(ip: str, timeout_ms: int) -> list[str]:
    """One-echo ``ping`` invocation in the local ``ping``'s syntax."""
    if host_os() == "windows":
        return ["ping", "-n", "1", "-w", str(int(timeout_ms)), ip]  # -w is milliseconds
    if host_os() == "linux":
        # iputils/busybox: -W is whole seconds.
        return ["ping", "-c", "1", "-W", str(max(1, math.ceil(timeout_ms / 1000))), ip]
    # Other ping implementations disagree on the -W unit; the subprocess timeout bounds it.
    return ["ping", "-c", "1", ip]


def _subprocess_ping(ip: str, timeout_ms: int) -> bool:
    """Single-host ICMP probe via OS ``ping`` command (slow fallback)."""
    try:
        completed = subprocess.run(
            _ping_command(ip, timeout_ms),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=timeout_ms / 1000 + _SUBPROCESS_GRACE_S,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return completed.returncode == 0


def _send_echo(sock: socket.socket, packet: bytes, ip: str) -> bool:
    """Send one echo; waits for buffer space instead of dropping the host on ``EAGAIN``.

    Echoes to hosts whose ARP entry is still unresolved stay queued against the socket's
    send buffer, so a /24 burst can fill it; the space frees as ARP completes or fails.
    """
    for _attempt in range(_SEND_ATTEMPTS):
        outcome = _try_send(sock, packet, ip)
        if outcome != "busy":
            return outcome == "sent"
        select.select([], [sock], [], _SEND_WAIT_S)
    return False


def _try_send(sock: socket.socket, packet: bytes, ip: str) -> Literal["sent", "busy", "failed"]:
    try:
        sock.sendto(packet, (ip, 0))
    except BlockingIOError:
        return "busy"
    except OSError:
        return "failed"
    return "sent"


class IcmpScanner:
    """Batch ICMP echo scanner; picks the fastest transport the process may use."""

    def __init__(self, timeout_ms: int = ICMP_DEFAULT_TIMEOUT_MS) -> None:
        self._timeout_ms = int(timeout_ms)
        self._identifier = (os.getpid() & 0xFFFF) ^ (int(time.monotonic() * 1000) & 0xFFFF)
        self._raw_ok = _raw_socket_available()
        self._dgram_ok = not self._raw_ok and _dgram_socket_available()

    @property
    def uses_raw_sockets(self) -> bool:
        return self._raw_ok

    @property
    def transport(self) -> Transport:
        if self._raw_ok:
            return "raw"
        return "dgram" if self._dgram_ok else "subprocess"

    def batch_ping(self, ips: list[str]) -> PingResults:
        """Ping every IP in *ips*.

        Returns ``{ip: rtt_seconds | None}``.  *None* means the host did
        not respond within the scanner's timeout window.
        """
        if not ips:
            return {}
        if self._raw_ok:
            return self._batch_socket(ips, socket.SOCK_RAW)
        if self._dgram_ok:
            return self._batch_socket(ips, socket.SOCK_DGRAM)
        return self._batch_subprocess(ips)

    # ---- socket codepaths (raw and unprivileged datagram) -------------------

    def _batch_socket(self, ips: list[str], kind: socket.SocketKind) -> PingResults:
        try:
            sock = socket.socket(socket.AF_INET, kind, socket.IPPROTO_ICMP)
        except OSError:
            # Permission changed since construction: drop to the next transport.
            if kind == socket.SOCK_RAW:
                self._raw_ok = False
                self._dgram_ok = _dgram_socket_available()
            else:
                self._dgram_ok = False
            return self.batch_ping(ips)

        results: PingResults = {}
        with sock:
            sock.setblocking(False)
            pending = self._send_all(sock, ips[:_MAX_SEQUENCE], results)
            self._receive_replies(sock, pending, results, raw=kind == socket.SOCK_RAW)
        return results

    def _send_all(
        self, sock: socket.socket, ips: list[str], results: PingResults
    ) -> dict[int, str]:
        """Send one echo per IP; returns ``{sequence: ip}`` for every packet sent."""
        pending: dict[int, str] = {}
        for seq, ip in enumerate(ips, start=1):
            results.setdefault(ip, None)
            if _send_echo(sock, _build_echo_request(seq, self._identifier), ip):
                pending[seq] = ip
        return pending

    def _receive_replies(
        self, sock: socket.socket, pending: dict[int, str], results: PingResults, *, raw: bool
    ) -> None:
        deadline = time.monotonic() + self._timeout_ms / 1000.0 + _RECEIVE_GRACE_S
        while pending and time.monotonic() < deadline:
            ready, _, _ = select.select([sock], [], [], _SELECT_INTERVAL_S)
            if not ready:
                continue
            try:
                data, _addr = sock.recvfrom(1024)
            except OSError:
                continue
            reply = (
                _parse_reply(data, self._identifier)
                if raw
                else _parse_reply(data, identifier=None, offset=0)
            )
            ip = pending.pop(reply[0], None) if reply else None
            if reply and ip is not None:
                results[ip] = max(0.0, time.time() - reply[1])

    # ---- subprocess fallback ------------------------------------------------

    def _batch_subprocess(self, ips: list[str]) -> PingResults:
        results: PingResults = {}
        workers = min(ICMP_DEFAULT_CONCURRENCY, len(ips))
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {executor.submit(_subprocess_ping, ip, self._timeout_ms): ip for ip in ips}
            for future in as_completed(futures):
                # The subprocess fallback cannot measure RTT; 0.0 just means "alive".
                results[futures[future]] = 0.0 if future.result() else None
        return results
