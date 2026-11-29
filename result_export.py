from pathlib import Path
import re

RESULT_DIR = Path("最终端口IP结果")
DEFAULT_RESULT_NAME = "自定义扫描结果文件名"
_INVALID_FILENAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def normalize_result_filename(name):
    """Return a safe .txt filename supplied by the user."""
    name = (name or "").strip() or DEFAULT_RESULT_NAME
    if name.lower().endswith(".txt"):
        name = name[:-4].strip()
    if not name or name in (".", "..") or _INVALID_FILENAME_CHARS.search(name):
        raise ValueError("请输入合法的文件名，不能包含路径或英文特殊字符。")
    return name + ".txt"


def export_ip_port_results(data, filename, directory=RESULT_DIR):
    """Write non-empty results and return the Path; otherwise return None."""
    if not data:
        return None
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    output_path = directory / normalize_result_filename(filename)
    with output_path.open("w", encoding="utf-8", newline="\n") as file:
        for row in data:
            file.write(f"{row[0]}:{row[-1]}\n")
    return output_path


def has_positive_speed(value):
    """Accept positive speeds, including 10.00/20.00, and reject invalid values."""
    try:
        return float(value) > 0
    except (TypeError, ValueError):
        return False
