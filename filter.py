import argparse
import csv
import ipaddress
import math
from pathlib import Path
import re
import sys

from app_paths import APP_DIR
from result_export import RESULT_DIR, atomic_text_output, export_ip_port_results, normalize_result_filename

INPUT_FILE = "08-针对性测速结果完整文件.txt"
OUTPUT_FILE = "09-最终可视化测试结果.csv"
HEADER = ("IP地址", "已发送", "已接收", "丢包率", "平均延迟", "下载速度 (MB/s)", "端口号")
_PORT_MARKER = re.compile(r"端口\s*[:：]\s*([^,\s，)）]+)")
_IP_TOKEN = re.compile(r"(?:[0-9]+(?:\.[0-9A-Za-z]*){3}|[0-9A-Fa-f]*:[0-9A-Fa-f:.%]+)")


def _read_legacy_text(path):
    try:
        return path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        try:
            return path.read_text(encoding="gbk")
        except UnicodeDecodeError as error:
            raise ValueError(f"无法将 {path} 读取为 UTF-8 或 GBK 文本。") from error


def _parse_result_row(values, port):
    if len(values) != 6:
        raise ValueError("测速结果必须包含 IP 地址、发送数、接收数、丢包率、延迟和速度这六列。")
    if port is None:
        raise ValueError("在此结果前找不到所属端口。")
    ip = ipaddress.ip_address(values[0])
    sent, received = map(int, values[1:3])
    loss, delay, speed = map(float, values[3:])
    if not (0 <= received <= sent):
        raise ValueError("发送数或接收数超出有效范围。")
    if not all(math.isfinite(value) and value >= 0 for value in (loss, delay, speed)) or loss > 1:
        raise ValueError("丢包率、延迟或速度超出有效范围。")
    if speed > 0:
        return [str(ip), *values[1:], port]
    return None


def parse_legacy_speedtest_results(input_file):
    """Read rows from existing CloudflareST text logs, with file and line errors."""
    path = Path(input_file)
    data = []
    port = None
    saw_port = False
    report = _read_legacy_text(path)
    for line_number, line in enumerate(report.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        if line.startswith("# XIU2/CloudflareSpeedTest"):
            port = None
            continue
        marker = _PORT_MARKER.search(line)
        try:
            if marker:
                value = marker[1]
                if not re.fullmatch(r"[0-9]{1,5}", value) or not 1 <= int(value) <= 65535:
                    raise ValueError(f"无效端口：{value!r}")
                port = str(int(value))
                saw_port = True
                continue
            values = line.split()
            if _IP_TOKEN.fullmatch(values[0]):
                row = _parse_result_row(values, port)
                if row is not None:
                    data.append(row)
        except ValueError as error:
            raise ValueError(f"{path} 第 {line_number} 行：{error}") from error

    if report.strip() and not saw_port:
        raise ValueError(f"{path} 中没有可识别的 CloudflareST 端口记录。")
    return data


def write_speedtest_csv(output_file, data, *, header=HEADER):
    with atomic_text_output(output_file, encoding="gbk", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(header)
        writer.writerows(data)


def main(argv=None):
    parser = argparse.ArgumentParser(description="从已有的测速日志导出 CSV 和 IP:端口结果。")
    parser.add_argument("filename", nargs="?", default="", metavar="结果文件名")
    args = parser.parse_args(argv)
    csv_path = APP_DIR / OUTPUT_FILE
    result_dir = APP_DIR / RESULT_DIR
    try:
        result_path = result_dir / normalize_result_filename(args.filename)
        data = parse_legacy_speedtest_results(APP_DIR / INPUT_FILE)
        exported_path = export_ip_port_results(data, args.filename, result_dir)
        write_speedtest_csv(csv_path, data)
    except (OSError, ValueError) as error:
        print(f"导出失败：{error}", file=sys.stderr)
        return 1

    if exported_path is not None:
        print(f"已导出 {len(data)} 条结果到 {csv_path} 和 {exported_path}。")
    else:
        print(f"本次未找到有效节点。{csv_path} 仅包含表头，未生成 IP:端口结果。")
        if result_path.is_file():
            print(f"已保留以前的结果文件 {result_path}，其内容不属于本次运行。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
