import csv
import ipaddress
from pathlib import Path
import tempfile

from authorized_targets import read_endpoints, require_endpoints, require_speedtest_url
from result_export import atomic_text_output, has_positive_speed
from speedtest_process import run_cloudflarest_group
from text_io import read_text_with_fallback


def group_ip_ports(lines):
    groups = {}
    for line in lines:
        line = line.strip()
        if not line:
            continue
        ip, port = line.rsplit(":", 1)
        ipaddress.ip_address(ip)
        port = str(int(port))
        groups.setdefault(port, set()).add(ip)
    return {
        port: sorted(ips, key=ipaddress.ip_address)
        for port, ips in sorted(groups.items(), key=lambda item: int(item[0]))
    }


def read_cloudflarest_csv(csv_path, port):
    csv_path = Path(csv_path)
    rows = []
    fields = ("IP地址", "已发送", "已接收", "丢包率", "平均延迟", "下载速度(MB/s)")
    with open(csv_path, "r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        headers = {"".join(key.split()) for key in (reader.fieldnames or ())}
        if not set(fields).issubset(headers):
            raise ValueError(f"{csv_path.name} 缺少必要的测速列。")
        for raw_row in reader:
            if None in raw_row or any(value is None for value in raw_row.values()):
                raise ValueError(f"{csv_path.name} 第 {reader.line_num} 行列数错误。")
            row = {"".join(key.split()): value for key, value in raw_row.items()}
            if not has_positive_speed(row["下载速度(MB/s)"]):
                continue
            rows.append([row[field] for field in fields] + [str(port)])
    return rows


def run_grouped_speedtest(
    input_file, output_file, url, *, authorized_scope, progress=print,
    should_stop=None, latency_limit=6000, extra_args=(),
):
    require_speedtest_url(url)
    with open(input_file, "r", encoding="utf-8") as file:
        lines = file.readlines()
    require_endpoints(read_endpoints(lines), authorized_scope)
    groups = group_ip_ports(lines)
    if should_stop is not None and should_stop():
        raise InterruptedError("测速已取消。")
    results = []
    with atomic_text_output(output_file, encoding="utf-8", newline="\n") as output, tempfile.TemporaryDirectory() as temp_dir:
        temp_dir = Path(temp_dir)
        for index, (port, ips) in enumerate(groups.items(), 1):
            if should_stop is not None and should_stop():
                raise InterruptedError("测速已取消。")
            progress(f"正在测速端口 {port}：{len(ips)} 个 IP（第 {index}/{len(groups)} 组）")
            ip_file = temp_dir / f"ips-{port}.txt"
            csv_file = temp_dir / f"result-{port}.csv"
            log_file = temp_dir / f"cloudflarest-{port}.log"
            ip_file.write_text("".join(f"{ip}\n" for ip in ips), encoding="utf-8")
            returncode = run_cloudflarest_group(
                ip_file, port, url, csv_file, log_file,
                timeout=max(300, len(ips) * 2),
                latency_limit=latency_limit,
                extra_args=extra_args,
                should_stop=should_stop,
            )
            log_text = read_text_with_fallback(log_file)
            output.write(log_text)
            output.write("\n")
            if should_stop is not None and should_stop():
                raise InterruptedError("测速已取消。")
            if returncode != 0:
                raise RuntimeError(f"端口 {port} 测速失败（退出码 {returncode}）：{log_text.strip()}")
            # CloudflareST 2.2.5 exits successfully without a CSV when no result passed its filters.
            rows = read_cloudflarest_csv(csv_file, port) if csv_file.is_file() else []
            results.extend(rows)
            progress(f"端口 {port} 测速完成，得到 {len(rows)} 个有效节点。")
    return results
