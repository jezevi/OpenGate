"""Low-level IPv4/IPv6 + TCP/UDP raw packet helpers for WinDivert/pydivert."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

_IPV6_EXT_8B_HEADERS = frozenset({0, 43, 60})
_TCP_PROTOCOL = 6
_UDP_PROTOCOL = 17
_TCP_FLAG_PSH = 0x08


@dataclass(frozen=True)
class PacketLayout:
    """Parsed header offsets for an IPv4/IPv6 TCP or UDP packet."""

    ip_version: int
    l4_offset: int
    header_len: int

    @property
    def tcp_offset(self) -> int:
        return self.l4_offset


def parse_tcp_layout(raw: bytes, payload_len: int) -> PacketLayout:
    """Determine IP version, TCP header offset, and total header length from raw bytes."""
    ip_version, l4_offset = _parse_ip_l4_offset(raw, expected_protocol=_TCP_PROTOCOL, min_l4_len=20)
    tcp_header_len = ((raw[l4_offset + 12] >> 4) & 0x0F) * 4
    if tcp_header_len < 20:
        raise ValueError(f"Invalid TCP header length: {tcp_header_len}.")

    header_len = l4_offset + tcp_header_len
    if header_len + payload_len != len(raw):
        raise ValueError(
            f"Header/payload length mismatch: header={header_len}, "
            f"payload={payload_len}, raw={len(raw)}."
        )
    return PacketLayout(ip_version=ip_version, l4_offset=l4_offset, header_len=header_len)


def parse_udp_layout(raw: bytes, payload_len: int) -> PacketLayout:
    """Determine IP version, UDP header offset, and total header length from raw bytes."""
    ip_version, l4_offset = _parse_ip_l4_offset(raw, expected_protocol=_UDP_PROTOCOL, min_l4_len=8)
    header_len = l4_offset + 8
    if header_len + payload_len != len(raw):
        raise ValueError(
            f"Header/payload length mismatch: header={header_len}, "
            f"payload={payload_len}, raw={len(raw)}."
        )
    return PacketLayout(ip_version=ip_version, l4_offset=l4_offset, header_len=header_len)


def _parse_ip_l4_offset(
    raw: bytes,
    *,
    expected_protocol: int,
    min_l4_len: int,
) -> tuple[int, int]:
    """Locate the Layer-4 header offset inside an IPv4 or IPv6 packet."""
    if len(raw) < 20 + min_l4_len:
        raise ValueError(f"Packet too short ({len(raw)} bytes) for IP + L4 headers.")

    ip_version = raw[0] >> 4
    if ip_version == 4:
        ip_header_len = (raw[0] & 0x0F) * 4
        if ip_header_len < 20 or len(raw) < ip_header_len + min_l4_len:
            raise ValueError("Invalid IPv4 header length.")
        if raw[9] != expected_protocol:
            raise ValueError(f"Expected IPv4 protocol {expected_protocol}, got {raw[9]}.")
        return 4, ip_header_len

    if ip_version == 6:
        if len(raw) < 40 + min_l4_len:
            raise ValueError("Packet too short for IPv6 + L4 headers.")
        return 6, _find_ipv6_l4_offset(raw, expected_protocol, min_l4_len)

    raise ValueError(f"Unsupported IP version: {ip_version}.")


def _find_ipv6_l4_offset(raw: bytes, expected_protocol: int, min_l4_len: int) -> int:
    """Walk IPv6 base header and extension headers to locate the target L4 header."""
    next_hdr = raw[6]
    pos = 40

    while next_hdr != expected_protocol:
        if pos + 2 > len(raw):
            raise ValueError("Truncated IPv6 extension header.")
        cur_next = raw[pos]
        if next_hdr in _IPV6_EXT_8B_HEADERS:
            pos += (raw[pos + 1] + 1) * 8
        elif next_hdr == 44:  # Fragment header (fixed 8 bytes)
            pos += 8
        elif next_hdr == 51:  # Authentication header
            pos += (raw[pos + 1] + 2) * 4
        else:
            raise ValueError(
                f"Unsupported IPv6 next header {next_hdr}; expected {expected_protocol}."
            )
        next_hdr = cur_next

    if len(raw) < pos + min_l4_len:
        raise ValueError("Truncated IPv6 L4 header.")
    return pos


def _apply_ip_updates(
    new_raw: bytearray,
    ip_version: int,
    *,
    ip_id_delta: int = 0,
    ip_id_zero: bool = False,
    ttl: int | None = None,
) -> None:
    """Update IP length, Identification, and TTL/Hop-Limit in ``new_raw``."""
    if ip_version == 4:
        new_raw[2:4] = len(new_raw).to_bytes(2, "big")
        if ip_id_zero:
            new_raw[4:6] = b"\x00\x00"
        elif ip_id_delta:
            orig_id = int.from_bytes(new_raw[4:6], "big")
            new_raw[4:6] = ((orig_id + ip_id_delta) & 0xFFFF).to_bytes(2, "big")
        if ttl is not None:
            new_raw[8] = max(1, min(255, int(ttl)))
    elif ip_version == 6:
        new_raw[4:6] = (len(new_raw) - 40).to_bytes(2, "big")
        if ttl is not None:
            new_raw[7] = max(1, min(255, int(ttl)))


def has_tcp_timestamp(raw: bytes, tcp_off: int, header_len: int) -> bool:
    """Return True if the TCP header contains a valid RFC 7323 Timestamps option (kind=8)."""
    pos = tcp_off + 20
    while pos < header_len:
        kind = raw[pos]
        if kind == 0:  # End of Option List
            return False
        if kind == 1:  # NOP
            pos += 1
            continue
        if pos + 2 > header_len:
            return False
        opt_len = raw[pos + 1]
        if opt_len < 2 or pos + opt_len > header_len:
            return False
        if kind == 8 and opt_len == 10:
            return True
        pos += opt_len
    return False


def _patch_tcp_timestamp(raw: bytearray, tcp_off: int, header_len: int, delta: int) -> bool:
    """Add ``delta`` (mod 2^32) to the TCP Timestamps TSval field if present."""
    pos = tcp_off + 20
    while pos < header_len:
        kind = raw[pos]
        if kind == 0:
            return False
        if kind == 1:
            pos += 1
            continue
        if pos + 2 > header_len:
            return False
        opt_len = raw[pos + 1]
        if opt_len < 2 or pos + opt_len > header_len:
            return False
        if kind == 8 and opt_len == 10:
            ts_val = int.from_bytes(raw[pos + 2 : pos + 6], "big")
            new_ts = (ts_val + delta) & 0xFFFFFFFF
            raw[pos + 2 : pos + 6] = new_ts.to_bytes(4, "big")
            return True
        pos += opt_len
    return False


def build_tcp_packet(
    template_packet: Any,
    layout: PacketLayout,
    new_payload: bytes,
    seq_num: int,
    *,
    ack_num: int | None = None,
    ip_id_delta: int = 0,
    ip_id_zero: bool = False,
    clear_psh: bool = False,
    ttl: int | None = None,
    tcp_ts_delta: int = 0,
    corrupt_tcp_checksum: bool = False,
    packet_factory: Callable[..., Any] | None = None,
) -> Any:
    """Create a new TCP Packet cloned from ``template_packet`` with updated payload and headers."""
    if packet_factory is None:
        import pydivert

        packet_factory = pydivert.Packet

    orig_raw = bytes(template_packet.raw)
    new_raw = bytearray(orig_raw[: layout.header_len])
    new_raw.extend(new_payload)

    _apply_ip_updates(
        new_raw,
        layout.ip_version,
        ip_id_delta=ip_id_delta,
        ip_id_zero=ip_id_zero,
        ttl=ttl,
    )

    tcp_off = layout.l4_offset
    new_raw[tcp_off + 4 : tcp_off + 8] = (seq_num & 0xFFFFFFFF).to_bytes(4, "big")
    if ack_num is not None:
        new_raw[tcp_off + 8 : tcp_off + 12] = (ack_num & 0xFFFFFFFF).to_bytes(4, "big")
    if clear_psh:
        new_raw[tcp_off + 13] &= ~_TCP_FLAG_PSH
    if tcp_ts_delta:
        _patch_tcp_timestamp(new_raw, tcp_off, layout.header_len, tcp_ts_delta)

    packet = packet_factory(
        raw=new_raw,
        interface=template_packet.interface,
        direction=template_packet.direction,
    )
    packet.recalculate_checksums()

    if corrupt_tcp_checksum:
        orig_cksum = int.from_bytes(packet.raw[tcp_off + 16 : tcp_off + 18], "big")
        bad_cksum = (orig_cksum ^ 0xFFFF) & 0xFFFF
        if bad_cksum == orig_cksum:
            bad_cksum = (orig_cksum + 1) & 0xFFFF
        packet.raw[tcp_off + 16 : tcp_off + 18] = bad_cksum.to_bytes(2, "big")

    return packet


def build_udp_packet(
    template_packet: Any,
    layout: PacketLayout,
    new_payload: bytes,
    *,
    ip_id_delta: int = 0,
    ttl: int | None = None,
    packet_factory: Callable[..., Any] | None = None,
) -> Any:
    """Create a new UDP Packet cloned from ``template_packet`` with updated payload and headers."""
    if packet_factory is None:
        import pydivert

        packet_factory = pydivert.Packet

    orig_raw = bytes(template_packet.raw)
    new_raw = bytearray(orig_raw[: layout.header_len])
    new_raw.extend(new_payload)

    _apply_ip_updates(
        new_raw,
        layout.ip_version,
        ip_id_delta=ip_id_delta,
        ttl=ttl,
    )

    udp_off = layout.l4_offset
    udp_len = 8 + len(new_payload)
    new_raw[udp_off + 4 : udp_off + 6] = udp_len.to_bytes(2, "big")

    packet = packet_factory(
        raw=new_raw,
        interface=template_packet.interface,
        direction=template_packet.direction,
    )
    packet.recalculate_checksums()
    return packet
