import ctypes
import os


def enable_windows_dpi_awareness():
    """Enable native rendering before Tkinter is imported and return its scale."""
    if os.name != "nt":
        return 1.0
    try:
        ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    except (AttributeError, OSError):
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except (AttributeError, OSError):
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except (AttributeError, OSError):
                pass
    try:
        return ctypes.windll.user32.GetDpiForSystem() / 96.0
    except (AttributeError, OSError):
        return 1.0


DPI_SCALE = enable_windows_dpi_awareness()
