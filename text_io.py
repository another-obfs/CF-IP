from pathlib import Path


def read_text_with_fallback(file_path):
    """Read UTF-8 or Windows Chinese GBK output without hiding the real error."""
    data = Path(file_path).read_bytes()
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("gbk", errors="replace")
