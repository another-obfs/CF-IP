from contextlib import contextmanager
import os
from pathlib import Path
import re
import tempfile
import xml.etree.ElementTree as ET


_INVALID_NAME = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_DEVICE_NAME = re.compile(r'(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])', re.IGNORECASE)


def scan_xml_destination(directory, basename):
    """Return an XML destination under directory without following its leaf entry."""
    stem = basename[:-4] if basename.lower().endswith(".xml") else basename
    filename = stem + ".xml"
    device = stem.split(".", 1)[0].rstrip(" ")
    if (
        not stem.strip()
        or stem.endswith((".", " "))
        or _INVALID_NAME.search(stem)
        or _DEVICE_NAME.fullmatch(device)
        or len(filename.encode("utf-16-le")) > 510
    ):
        raise ValueError("请输入有效的 Windows XML 文件名。")
    return Path(directory).resolve() / filename


def _validate_scan_xml(path):
    try:
        with path.open("rb") as file:
            events = ET.iterparse(file, events=("start", "end"))
            _, root = next(events)
            if root.tag != "nmaprun":
                raise ValueError("扫描结果的 XML 根元素应为 nmaprun。")
            depth = 0
            for event, element in events:
                if event == "start":
                    depth += 1
                else:
                    if depth == 1:
                        root.remove(element)
                    depth -= 1
    except ET.ParseError as exc:
        raise ValueError(f"扫描未生成完整的 XML：{exc}") from exc


class _ScanOutput:
    def __init__(self, path, destination):
        self.path = path
        self.destination = destination

    def publish(self, *, replace_existing=False):
        """Publish validated XML, replacing an existing file only with approval."""
        _validate_scan_xml(self.path)
        if replace_existing:
            os.replace(self.path, self.destination)
        elif os.name == "nt":
            os.rename(self.path, self.destination)
        else:
            os.link(self.path, self.destination)
        return self.destination


@contextmanager
def temporary_scan_xml(destination):
    """Keep incomplete output separate and remove it when the run ends."""
    destination = Path(destination)
    fd, temp_name = tempfile.mkstemp(prefix=".scan-", suffix=".xml.part", dir=destination.parent)
    path = Path(temp_name)
    try:
        os.close(fd)
        yield _ScanOutput(path, destination)
    finally:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
