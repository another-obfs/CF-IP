import sys
from pathlib import Path

APP_DIR = (
    Path(sys.executable).resolve().parent
    if getattr(sys, "frozen", False)
    else Path(__file__).resolve().parent
)

RESOURCE_DIR = Path(getattr(sys, "_MEIPASS", APP_DIR))


def resource_path(name):
    return RESOURCE_DIR / name
