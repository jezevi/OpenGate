"""Console-less Windows entry point for OpenGate."""

import sys
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from gui import run_gui  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(run_gui())
