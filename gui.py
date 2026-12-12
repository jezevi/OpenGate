"""Minimalist glassmorphism desktop UI for OpenGate using pywebview (EdgeChromium)."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import sys
import tempfile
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

_SINGLE_INSTANCE_MUTEX = "Local\\OpenGateSingleInstance"
_ERROR_ALREADY_EXISTS = 183


def _show_error(message: str) -> None:
    if sys.platform == "win32":
        user32 = ctypes.windll.user32
        user32.MessageBoxW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT]
        user32.MessageBoxW.restype = ctypes.c_int
        user32.MessageBoxW(None, message, "OpenGate — Ошибка запуска", 0x10)


def _acquire_single_instance_mutex(name: str = _SINGLE_INSTANCE_MUTEX) -> int | None:
    """Acquire a Windows mutex so only one OpenGate instance runs at a time.

    Returns the mutex handle on success, or ``None`` if another instance is already running
    (bringing its existing window to the foreground when possible).
    """
    if sys.platform != "win32":
        return 1
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CreateMutexW.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    handle = k32.CreateMutexW(None, False, name)
    if not handle:
        return 1  # Do not block startup if mutex API fails unexpectedly
    if ctypes.get_last_error() == _ERROR_ALREADY_EXISTS:
        k32.CloseHandle(handle)
        try:
            user32 = ctypes.windll.user32
            user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
            user32.FindWindowW.restype = wintypes.HWND
            user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
            user32.ShowWindow.restype = wintypes.BOOL
            user32.SetForegroundWindow.argtypes = [wintypes.HWND]
            user32.SetForegroundWindow.restype = wintypes.BOOL
            existing = user32.FindWindowW(None, "OpenGate")
            if existing:
                user32.ShowWindow(existing, 9)  # SW_RESTORE
                user32.SetForegroundWindow(existing)
        except Exception:
            pass
        return None
    return int(handle)


def _release_single_instance_mutex(handle: int | None) -> None:
    if sys.platform != "win32" or not handle or handle == 1:
        return
    try:
        k32 = ctypes.windll.kernel32
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.CloseHandle(handle)
    except Exception:
        pass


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

    shell32 = ctypes.windll.shell32
    shell32.ShellExecuteW.argtypes = [
        wintypes.HWND,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_int,
    ]
    shell32.ShellExecuteW.restype = ctypes.c_void_p
    rc = shell32.ShellExecuteW(None, "runas", target_exe, params, work_dir, 1)
    return int(rc or 0) > 32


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
        self._quit_done = False
        self._autostart = get_autostart_enabled() if check_autostart else False

    def attach_window(self, window: Any, tray: WindowsTrayIcon | None = None) -> None:
        self._window = window
        self._tray = tray
        if tray is not None:
            self._engine.set_on_state_change(tray.update_tooltip)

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

    def set_lists(self, custom_domains: list[str], excluded_processes: list[str]) -> dict[str, Any]:
        """Update both custom domains and excluded processes in a single engine reload."""
        return self._with_bridge_state(
            self._engine.update_settings(
                custom_domains=custom_domains,
                excluded_processes=excluded_processes,
            )
        )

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
        if self._quit_done:
            return
        self._quit_done = True
        self._exiting = True
        self._engine.set_on_state_change(None)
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
        dwmapi.DwmSetWindowAttribute.argtypes = [
            wintypes.HWND,
            wintypes.DWORD,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        dwmapi.DwmSetWindowAttribute.restype = ctypes.c_long
        dwmapi.DwmSetWindowAttribute(hwnd, 33, ctypes.byref(ctypes.c_int(2)), 4)
        dwmapi.DwmSetWindowAttribute(hwnd, 34, ctypes.byref(ctypes.c_int(0x00111111)), 4)
        if icon_path is not None and icon_path.is_file():
            user32 = ctypes.windll.user32
            user32.LoadImageW.argtypes = [
                wintypes.HINSTANCE,
                wintypes.LPCWSTR,
                wintypes.UINT,
                ctypes.c_int,
                ctypes.c_int,
                wintypes.UINT,
            ]
            user32.LoadImageW.restype = wintypes.HANDLE
            user32.SendMessageW.argtypes = [
                wintypes.HWND,
                wintypes.UINT,
                wintypes.WPARAM,
                wintypes.LPARAM,
            ]
            user32.SendMessageW.restype = ctypes.c_ssize_t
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
    mutex_handle: int | None = None
    try:
        if "--no-elevate" not in sys.argv and elevate_if_needed():
            return 0

        mutex_handle = _acquire_single_instance_mutex()
        if mutex_handle is None:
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

        def on_closing() -> bool:
            if not bridge._exiting:
                st = engine.get_state()
                if bool(st.get("minimize_to_tray", True)):
                    try:
                        window.hide()
                        return False
                    except Exception:
                        pass
            return True

        def on_closed() -> None:
            bridge.quit_app()

        window.events.shown += on_shown
        window.events.closing += on_closing
        window.events.closed += on_closed
        webview.start(gui="edgechromium")
        bridge.quit_app()
        return 0
    except Exception as exc:
        tb = traceback.format_exc()
        err_log = get_app_dir() / "gui_error.log"
        try:
            err_log.write_text(tb, encoding="utf-8")
        except OSError:
            err_log = Path(tempfile.gettempdir()) / "opengate_gui_error.log"
            try:
                err_log.write_text(tb, encoding="utf-8")
            except OSError:
                pass
        _show_error(f"{exc}\n\nПодробности сохранены в:\n{err_log}")
        return 1
    finally:
        _release_single_instance_mutex(mutex_handle)


if __name__ == "__main__":
    raise SystemExit(run_gui())
