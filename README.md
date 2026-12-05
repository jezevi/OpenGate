# OpenGate

*made by Jez*

Windows 11/10 selective DPI bypass desktop utility built on WinDivert (`pydivert`) with an embedded Telegram WebSocket bridge (`127.0.0.1:1445`, avoiding external `1443`), network diagnostics, and Neo-Brutalist EdgeChromium UI (`pywebview`).

## Features

- **Selective DPI Desync** (`main.py`, `strategies/`):
  - `zapret_alt2` (`Fake` + `SeqOvl` + `bad_seq`), `multisplit`, `fake_split`, and `split` strategies.
  - Handles Post-Quantum truncated TLS ClientHellos only for allowed CDN/target ranges without touching unrelated apps.
  - QUIC (`drop` / `fake`) and UDP voice/STUN desync (`discord_voice_port_ranges`, port `3478`).
- **RF Safety & Game Compatibility** (`anticheat.py`, `main.py`):
  - Protects `.ru`, `.su`, `.рф` (`xn--p1ai`), banking, and government domains (`ru_bypass_protect`).
  - Excludes game launchers and clients (`steam.exe`, `steamwebhelper.exe`, `gameoverlayui.exe` + custom list) from both TCP and UDP handling.
  - Read-only anti-cheat detection (`Riot Vanguard`, `FACEIT AC` auto-pause + `BattlEye` advisory) with clean WinDivert SCM driver unload on stop.
- **Network Diagnostics & Broken Proxy Repair** (`diagnostics.py`):
  - Detects stale/dead Windows WinINET system proxies (`127.0.0.1:...`) and provides a one-click reset.
  - Concurrent TCP/TLS probes distinguishing direct reachability, TLS DPI blocks, and ISP SYN/IP blocks.
- **Telegram Desktop WSS Bridge** (`tg_ws_bridge.py`):
  - Pure-stdlib SOCKS5 -> `/apiws` bridge using native Windows `bcrypt.dll` AES-256-CTR + `MtprotoFrameSplitter`.
  - Optional Cloudflare Worker relay (`tg_ws_worker` / `OPENGATE_TG_WORKER`) with a built-in `WebSocketPair` snippet when direct Telegram DC IPs are SYN-blocked.
- **Desktop UX** (`gui.py`, `tray.py`, `ui/index.html`):
  - Frameless Win11 UI in a warm Neo-Brutalist style, native Win32 system tray icon (`ctypes`), and optional Task Scheduler autostart (`OpenGateAutoStart`).

## Quick Start (Source)

```powershell
pip install -r requirements.txt
python gui.py
```

> Requires Administrator privileges (UAC) to open the WinDivert driver.

## Running Tests

```powershell
python -m unittest discover -s tests -v
```

## Building Portable Release

```powershell
python -m PyInstaller --noconfirm --clean OpenGate.spec
```

See [README_БЕЗОПАСНОСТЬ.txt](README_%D0%91%D0%95%D0%97%D0%9E%D0%9F%D0%90%D0%A1%D0%9D%D0%9E%D0%A1%D0%A2%D0%AC.txt) for anti-cheat & security architecture notes.
