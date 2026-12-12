"""Frozen-safe (PyInstaller) and source-safe path resolution helpers."""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller bundle."""
    return bool(getattr(sys, "frozen", False))


def get_bundle_dir() -> Path:
    """Return directory containing bundled read-only assets (ui, bin, default lists)."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass).resolve()
    return Path(__file__).resolve().parent


def _is_dir_writable(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".opengate_write_test"
        probe.write_bytes(b"")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def get_app_dir() -> Path:
    """Return directory for writable config, logs, and downloaded registry lists.

    Falls back to ``%LOCALAPPDATA%\\OpenGate`` if the frozen executable resides in a
    read-only directory (e.g. ``Program Files``).
    """
    if is_frozen():
        exe_dir = Path(sys.executable).resolve().parent
        if _is_dir_writable(exe_dir):
            return exe_dir
        local_app = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        if local_app:
            fallback = Path(local_app) / "OpenGate"
            if _is_dir_writable(fallback):
                return fallback
        return exe_dir
    return Path(__file__).resolve().parent


def get_config_path(filename: str = "config.json") -> Path:
    """Return the path to ``config.json`` in the writable application directory."""
    return get_app_dir() / filename


def ensure_writable_config(filename: str = "config.json") -> Path:
    """Return writable config path, copying the bundled default if absent."""
    app_cfg = get_app_dir() / filename
    if not app_cfg.is_file():
        bundled = get_bundle_dir() / filename
        if bundled.is_file():
            shutil.copy2(bundled, app_cfg)
    return app_cfg


def get_ui_index() -> Path:
    """Return path to ``ui/index.html``."""
    local = get_app_dir() / "ui" / "index.html"
    if local.is_file():
        return local
    return get_bundle_dir() / "ui" / "index.html"


def get_lists_dir() -> Path:
    """Return writable ``lists/`` directory, seeding bundled lists if missing."""
    app_lists = get_app_dir() / "lists"
    bundle_lists = get_bundle_dir() / "lists"
    if not app_lists.exists() and bundle_lists.is_dir():
        shutil.copytree(bundle_lists, app_lists, dirs_exist_ok=True)
    else:
        app_lists.mkdir(parents=True, exist_ok=True)
        if bundle_lists.is_dir():
            for item in bundle_lists.iterdir():
                target = app_lists / item.name
                if item.is_file() and not target.is_file():
                    shutil.copy2(item, target)
    return app_lists


def get_bin_dirs(extra_bin_dir: str = "") -> list[Path]:
    """Return ordered candidate directories for zapret ``.bin`` decoy patterns."""
    candidates: list[Path] = []
    for candidate in (
        get_app_dir() / "bin",
        get_bundle_dir() / "bin",
        Path(extra_bin_dir) if extra_bin_dir else None,
    ):
        if candidate is not None and candidate not in candidates:
            candidates.append(candidate)
    return candidates
