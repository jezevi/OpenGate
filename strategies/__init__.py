"""DPI bypass strategies for OpenGate."""

from strategies.fake import (
    DEFAULT_BAD_ACK_OFFSET,
    FakeResult,
    UdpFakeResult,
    apply_fake_strategy,
    apply_udp_fake_strategy,
    build_fake_client_hello,
    build_fake_discord_udp,
    build_fake_http_request,
    build_fake_quic_initial,
    patch_tls_client_hello,
    send_fake_packet,
)
from strategies.split import SplitResult, apply_split_strategy
from strategies.zapret_combo import ZapretComboResult, apply_zapret_combo_strategy

__all__ = [
    "FakeResult",
    "SplitResult",
    "UdpFakeResult",
    "ZapretComboResult",
    "apply_fake_strategy",
    "apply_split_strategy",
    "apply_udp_fake_strategy",
    "apply_zapret_combo_strategy",
    "build_fake_client_hello",
    "build_fake_discord_udp",
    "build_fake_http_request",
    "build_fake_quic_initial",
    "send_fake_packet",
]
