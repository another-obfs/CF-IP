import ctypes
import re

_PORT_RE = re.compile(r"^(\d+)(?:-(\d+))?$")


def validate_port_ranges(value):
    if not value or not value.strip():
        raise ValueError("端口不能为空。")
    for item in value.split(','):
        match = _PORT_RE.fullmatch(item.strip())
        if not match:
            raise ValueError(f"端口格式不正确: {item}")
        start = int(match.group(1))
        end = int(match.group(2) or start)
        if not (1 <= start <= end <= 65535):
            raise ValueError(f"端口范围不正确: {item}")
    return value


def validate_rate(value):
    try:
        rate = int(value)
    except (TypeError, ValueError):
        raise ValueError("扫描速率必须是正整数。")
    if rate <= 0:
        raise ValueError("扫描速率必须是正整数。")
    return rate


def is_windows_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False
