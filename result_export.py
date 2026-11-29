from contextlib import contextmanager
import math
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile

RESULT_DIR = Path("最终端口IP结果")
DEFAULT_RESULT_NAME = "自定义扫描结果文件名"
_INVALID_FILENAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_RESERVED_WINDOWS_NAMES = re.compile(r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])", re.IGNORECASE)


def normalize_result_filename(name):
    """Return a safe .txt filename supplied by the user."""
    name = (name or "").strip() or DEFAULT_RESULT_NAME
    if name.lower().endswith(".txt"):
        name = name[:-4].strip()
    if not name or name.endswith(".") or _INVALID_FILENAME_CHARS.search(name):
        raise ValueError("请输入合法的文件名，不能包含路径或英文特殊字符。")
    if _RESERVED_WINDOWS_NAMES.fullmatch(name.split(".", 1)[0].rstrip()):
        raise ValueError(f"不能使用 Windows 保留名称：{name}")
    return name + ".txt"


@contextmanager
def atomic_text_output(path, *, encoding, newline):
    """Replace an output only after it has been written and closed successfully."""
    path = Path(path)
    temporary_path = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding=encoding, newline=newline,
            dir=str(path.parent), suffix=".tmp", delete=False,
        ) as file:
            temporary_path = Path(file.name)
            yield file
        os.replace(str(temporary_path), str(path))
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass


def export_ip_port_results(data, filename, directory=RESULT_DIR):
    """Write non-empty results and return the Path; otherwise return None."""
    if not data:
        return None
    output_path = Path(directory) / normalize_result_filename(filename)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with atomic_text_output(output_path, encoding="utf-8", newline="\n") as file:
        for row in data:
            file.write(f"{row[0]}:{row[-1]}\n")
    return output_path


def has_positive_speed(value):
    """Accept positive speeds, including 10.00/20.00, and reject invalid values."""
    try:
        speed = float(value)
        return math.isfinite(speed) and speed > 0
    except (TypeError, ValueError):
        return False
