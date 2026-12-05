"""Minimalist glassmorphism desktop UI for OpenGate using pywebview (EdgeChromium)."""

from __future__ import annotations

import ctypes
import sys
import traceback
from pathlib import Path
from typing import Any

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from engine import BypassEngine  # noqa: E402
from main import is_admin_windows  # noqa: E402
from paths import ensure_writable_config, get_app_dir, get_ui_index, is_frozen  # noqa: E402
from tray import WindowsTrayIcon, get_autostart_enabled, set_autostart_enabled  # noqa: E402


def _show_error(message: str) -> None:
    if sys.platform == "win32":
        ctypes.windll.user32.MessageBoxW(None, message, "OpenGate — Ошибка запуска", 0x10)


def elevate_if_needed() -> bool:
    """Prompt UAC elevation on Windows if not running as Administrator."""
    if sys.platform != "win32" or is_admin_windows():
        return False

    work_dir = str(get_app_dir())
    if is_frozen():
        params = " ".join(f'"{arg}"' for arg in sys.argv[1:])
        target_exe = sys.executable
    else:
        params = " ".join(f'"{arg}"' for arg in [str(Path(__file__).resolve()), *sys.argv[1:]])
        exe = Path(sys.executable)
        pythonw = exe.with_name("pythonw.exe")
        target_exe = str(pythonw if pythonw.is_file() else exe)

    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", target_exe, params, work_dir, 1)
    return int(rc) > 32


def _build_launch_command() -> str:
    """Build the command string used for Task Scheduler logon autostart."""
    if is_frozen():
        return f'"{sys.executable}"'
    exe = Path(sys.executable)
    pythonw = exe.with_name("pythonw.exe")
    runner = str(pythonw if pythonw.is_file() else exe)
    return f'"{runner}" "{Path(__file__).resolve()}"'


class DesktopBridge:
    """JavaScript <-> Python API exposed to the pywebview frontend."""

    def __init__(self, engine: BypassEngine, *, check_autostart: bool = True) -> None:
        self._engine = engine
        self._window: Any = None
        self._tray: WindowsTrayIcon | None = None
        self._exiting = False
        self._autostart = get_autostart_enabled() if check_autostart else False

    def attach_window(self, window: Any, tray: WindowsTrayIcon | None = None) -> None:
        self._window = window
        self._tray = tray

    def _with_bridge_state(self, state: dict[str, Any]) -> dict[str, Any]:
        state["autostart"] = self._autostart
        if self._tray is not None:
            self._tray.update_tooltip(bool(state.get("running")))
        return state

    def get_state(self) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.get_state())

    def start(self) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.start())

    def stop(self) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.stop())

    def set_strategy(self, strategy: str) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.update_settings(strategy=strategy))

    def set_services(self, services: dict[str, bool]) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.update_settings(services=services))

    def set_udp(self, enabled: bool) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.update_settings(udp_enabled=enabled))

    def set_quic_drop(self, drop_quic: bool) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.update_settings(quic_drop=drop_quic))

    def set_anticheat_auto_pause(self, enabled: bool) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.update_settings(auto_pause_anticheat=enabled))

    def set_ru_bypass_protect(self, enabled: bool) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.update_settings(ru_bypass_protect=enabled))

    def set_custom_domains(self, domains: list[str]) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.update_settings(custom_domains=domains))

    def set_excluded_processes(self, processes: list[str]) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.update_settings(excluded_processes=processes))

    def set_minimize_to_tray(self, enabled: bool) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.update_settings(minimize_to_tray=enabled))

    def set_autostart(self, enabled: bool) -> dict[str, Any]:
        ok, msg = set_autostart_enabled(bool(enabled), _build_launch_command())
        if ok:
            self._autostart = bool(enabled)
        state = self._engine.get_state()
        state["last_autotune"] = msg
        return self._with_bridge_state(state)

    def run_diagnostics(self) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.run_diagnostics())

    def fix_system_proxy(self) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.fix_system_proxy())

    def test_tg_worker(self, worker_host: str) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.test_tg_worker(worker_host))

    def set_tg_ws_enabled(self, enabled: bool) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.update_settings(tg_ws_enabled=enabled))

    def clear_logs(self) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.clear_logs())

    def auto_tune(self) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.auto_tune())

    def update_registry(self) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.update_registry())

    def open_telegram_proxy(self) -> dict[str, Any]:
        return self._with_bridge_state(self._engine.open_telegram_proxy())

    def show_window(self) -> None:
        if self._window is not None:
            try:
                self._window.show()
                self._window.restore()
            except Exception:
                pass

    def toggle_running(self) -> None:
        st = self._engine.get_state()
        if st.get("running"):
            self.stop()
        else:
            self.start()

    def minimize(self) -> None:
        if self._window is not None:
            self._window.minimize()

    def close(self) -> None:
        st = self._engine.get_state()
        if self._tray is not None and bool(st.get("minimize_to_tray", True)) and not self._exiting:
            if self._window is not None:
                try:
                    self._window.hide()
                    return
                except Exception:
                    pass
        self.quit_app()

    def quit_app(self) -> None:
        self._exiting = True
        self._engine.stop()
        if self._tray is not None:
            self._tray.stop()
        if self._window is not None:
            try:
                self._window.destroy()
            except Exception:
                pass


def _apply_win11_rounded_frame(window: Any, icon_path: Path | None = None) -> None:
    """Apply native Windows 11 DWM rounded corners, ink border, and taskbar icons."""
    if sys.platform != "win32":
        return
    try:
        hwnd = int(window.native.Handle.ToInt64())
        dwmapi = ctypes.windll.dwmapi
        dwmapi.DwmSetWindowAttribute(hwnd, 33, ctypes.byref(ctypes.c_int(2)), 4)
        dwmapi.DwmSetWindowAttribute(hwnd, 34, ctypes.byref(ctypes.c_int(0x00111111)), 4)
        if icon_path is not None and icon_path.is_file():
            user32 = ctypes.windll.user32
            hicon_sm = user32.LoadImageW(None, str(icon_path), 1, 16, 16, 0x00000010)
            hicon_lg = user32.LoadImageW(None, str(icon_path), 1, 48, 48, 0x00000010)
            if hicon_sm:
                user32.SendMessageW(hwnd, 0x0080, 0, hicon_sm)
            if hicon_lg:
                user32.SendMessageW(hwnd, 0x0080, 1, hicon_lg)
    except Exception:
        pass


def run_gui() -> int:
    """Launch the glassmorphism desktop window."""
    try:
        if "--no-elevate" not in sys.argv and elevate_if_needed():
            return 0

        try:
            import webview
        except ImportError:
            _show_error("Не установлен пакет pywebview.\nВыполните: pip install -r requirements.txt")
            return 1

        cfg_path = ensure_writable_config()
        ui_index = get_ui_index()
        engine = BypassEngine(cfg_path)
        bridge = DesktopBridge(engine)

        window = webview.create_window(
            title="OpenGate",
            url=ui_index.as_uri(),
            js_api=bridge,
            width=428,
            height=824,
            resizable=False,
            frameless=True,
            transparent=False,
            shadow=True,
            background_color="#faf7f0",
            easy_drag=False,
        )
        icon_file = ui_index.parent / "opengate.ico"
        active_icon_file = ui_index.parent / "opengate_active.ico"
        tray = WindowsTrayIcon(
            icon_path=icon_file,
            active_icon_path=active_icon_file,
            on_show=bridge.show_window,
            on_toggle=bridge.toggle_running,
            on_exit=bridge.quit_app,
            is_running=lambda: bool(engine.get_state().get("running")),
        )
        tray.start()
        bridge.attach_window(window, tray=tray)

        def on_shown() -> None:
            _apply_win11_rounded_frame(window, icon_path=icon_file)

        def on_closed() -> None:
            bridge.quit_app()

        window.events.shown += on_shown
        window.events.closed += on_closed
        webview.start(gui="edgechromium")
        bridge.quit_app()
        return 0
    except Exception as exc:
        err_log = get_app_dir() / "gui_error.log"
        err_log.write_text(traceback.format_exc(), encoding="utf-8")
        _show_error(f"{exc}\n\nПодробности сохранены в:\n{err_log}")
        return 1


if __name__ == "__main__":
    raise SystemExit(run_gui())
