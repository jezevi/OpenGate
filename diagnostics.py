"""Windows system-proxy repair, DPI vs IP-block diagnostics, and Cloudflare Worker probe."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ctypes
import socket
import ssl
import sys
import time
from dataclasses import dataclass
from typing import Any

from tg_ws_bridge import (
    WebSocketClient,
    _normalize_worker_host,
    inspect_windows_system_proxy,
)

INTERNET_OPTION_SETTINGS_CHANGED = 39
INTERNET_OPTION_REFRESH = 37


@dataclass(frozen=True)
class DiagnosticTarget:
    """Endpoint tested by the one-click Russian network diagnostic suite."""

    key: str
    title: str
    host: str
    ip_override: str | None = None
    port: int = 443


DIAGNOSTIC_TARGETS: tuple[DiagnosticTarget, ...] = (
    DiagnosticTarget("youtube", "YouTube", "www.youtube.com"),
    DiagnosticTarget("youtube_cdn", "YouTube CDN", "i.ytimg.com"),
    DiagnosticTarget("discord", "Discord", "discord.com"),
    DiagnosticTarget("cloudflare", "Cloudflare", "workers.dev"),
    DiagnosticTarget("telegram_ws", "Telegram WS", "kws2-1.web.telegram.org", ip_override="149.154.167.220"),
)


def _notify_wininet_refresh() -> None:
    """Broadcast WinINET setting changes so browsers and Steam reload proxy state at once."""
    if sys.platform != "win32":
        return
    try:
        import ctypes.wintypes as wintypes

        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        wininet.InternetSetOptionW.restype = wintypes.BOOL
        wininet.InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0)
        wininet.InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0)
    except Exception:
        pass


def disable_windows_system_proxy() -> dict[str, Any]:
    """Turn off HKCU Windows WinINET ProxyEnable and notify running apps immediately."""
    if sys.platform != "win32":
        info = inspect_windows_system_proxy()
        info["fixed"] = False
        return info

    import winreg

    changed = False
    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        0,
        winreg.KEY_READ | winreg.KEY_SET_VALUE,
    ) as key:
        try:
            cur_val, _ = winreg.QueryValueEx(key, "ProxyEnable")
        except OSError:
            cur_val = 0
        if int(cur_val) != 0:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            changed = True

    if changed:
        _notify_wininet_refresh()

    info = inspect_windows_system_proxy()
    info["fixed"] = changed
    return info


def probe_endpoint(
    target: DiagnosticTarget,
    *,
    tcp_timeout: float = 1.8,
    tls_timeout: float = 2.0,
) -> dict[str, Any]:
    """Probe TCP + TLS reachability to distinguish OK vs DPI block vs IP/SYN block."""
    started = time.perf_counter()
    ip_addr = target.ip_override
    if not ip_addr:
        try:
            infos = socket.getaddrinfo(target.host, target.port, socket.AF_INET, socket.SOCK_STREAM)
            if infos:
                ip_addr = str(infos[0][4][0])
            else:
                infos6 = socket.getaddrinfo(target.host, target.port, socket.AF_INET6, socket.SOCK_STREAM)
                if infos6:
                    ip_addr = str(infos6[0][4][0])
        except OSError as exc:
            return {
                "key": target.key,
                "title": target.title,
                "host": target.host,
                "ip": "",
                "status": "dns_error",
                "label": "Ошибка DNS",
                "detail": str(exc),
                "latency_ms": 0,
            }

    if not ip_addr:
        return {
            "key": target.key,
            "title": target.title,
            "host": target.host,
            "ip": "",
            "status": "dns_error",
            "label": "DNS не найден",
            "detail": f"Нет IP для {target.host}",
            "latency_ms": 0,
        }

    af = socket.AF_INET6 if ":" in ip_addr else socket.AF_INET
    raw_sock = socket.socket(af, socket.SOCK_STREAM)
    raw_sock.settimeout(tcp_timeout)
    try:
        raw_sock.connect((ip_addr, target.port))
    except OSError as exc:
        raw_sock.close()
        elapsed = int((time.perf_counter() - started) * 1000)
        return {
            "key": target.key,
            "title": target.title,
            "host": target.host,
            "ip": ip_addr,
            "status": "ip_blocked",
            "label": "IP-блок (SYN)",
            "detail": f"{ip_addr}:{target.port} — {exc} (нужен Worker/прокси)",
            "latency_ms": elapsed,
        }

    ctx = ssl.create_default_context()
    tls_sock: socket.socket | None = None
    try:
        raw_sock.settimeout(tls_timeout)
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=target.host)
        elapsed = int((time.perf_counter() - started) * 1000)
        return {
            "key": target.key,
            "title": target.title,
            "host": target.host,
            "ip": ip_addr,
            "status": "ok",
            "label": f"Доступен ({elapsed} мс)",
            "detail": f"{ip_addr}:{target.port} TLS OK",
            "latency_ms": elapsed,
        }
    except (ssl.SSLError, OSError) as exc:
        elapsed = int((time.perf_counter() - started) * 1000)
        return {
            "key": target.key,
            "title": target.title,
            "host": target.host,
            "ip": ip_addr,
            "status": "dpi_blocked",
            "label": "DPI-блок TLS",
            "detail": f"{ip_addr}:{target.port} — {exc} (подходит для OpenGate)",
            "latency_ms": elapsed,
        }
    finally:
        sock_to_close = tls_sock if tls_sock is not None else raw_sock
        try:
            sock_to_close.close()
        except OSError:
            pass


def check_tg_worker(raw_worker: str, *, timeout: float = 2.8) -> tuple[bool, str]:
    """Verify WebSocket upgrade through a user-supplied Cloudflare Worker relay."""
    host = _normalize_worker_host(raw_worker)
    if not host:
        return False, "Укажите домен Cloudflare Worker (например my-tg.workers.dev)"

    started = time.perf_counter()
    try:
        ws = WebSocketClient.connect(
            host,
            port=443,
            path="/kws2-1.web.telegram.org/apiws",
            use_tls=True,
            timeout=timeout,
        )
        ws.close()
        ms = int((time.perf_counter() - started) * 1000)
        return True, f"Worker {host} отвечает (WSS OK, {ms} мс)"
    except Exception as exc:
        return False, f"Worker {host} недоступен: {exc}"


def run_network_diagnostics(worker_host: str = "") -> dict[str, Any]:
    """Run concurrent TCP/TLS probes across core RF targets and inspect Windows proxy."""
    sys_proxy = inspect_windows_system_proxy()
    with ThreadPoolExecutor(max_workers=len(DIAGNOSTIC_TARGETS)) as pool:
        results = list(pool.map(probe_endpoint, DIAGNOSTIC_TARGETS))

    worker_clean = _normalize_worker_host(worker_host)
    if worker_clean:
        ok, msg = check_tg_worker(worker_clean)
        results.append(
            {
                "key": "tg_worker",
                "title": "TG Worker",
                "host": worker_clean,
                "ip": "",
                "status": "ok" if ok else "ip_blocked",
                "label": "WSS активен" if ok else "Worker ошибка",
                "detail": msg,
                "latency_ms": 0,
            }
        )

    counts = {
        "ok": sum(1 for item in results if item["status"] == "ok"),
        "dpi_blocked": sum(1 for item in results if item["status"] == "dpi_blocked"),
        "ip_blocked": sum(1 for item in results if item["status"] == "ip_blocked"),
    }
    return {
        "checked_at": time.strftime("%H:%M:%S"),
        "system_proxy": sys_proxy,
        "items": results,
        "summary": counts,
    }
