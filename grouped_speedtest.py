import csv
import ipaddress
from pathlib import Path
import tempfile

from result_export import has_positive_speed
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
    rows = []
    with open(csv_path, "r", encoding="utf-8-sig", newline="") as file:
        for raw_row in csv.DictReader(file):
            row = {"".join(key.split()): value for key, value in raw_row.items()}
            speed = row.get("下载速度(MB/s)", "0")
            if not has_positive_speed(speed):
                continue
            rows.append([
                row["IP地址"], row["已发送"], row["已接收"], row["丢包率"],
                row["平均延迟"], speed, str(port),
            ])
    return rows


def run_grouped_speedtest(input_file, output_file, url, progress=print, should_stop=None, latency_limit=6000, extra_args=()):
    with open(input_file, "r", encoding="utf-8") as file:
        groups = group_ip_ports(file.readlines())
    output_file = Path(output_file).resolve()
    output_file.write_text("", encoding="utf-8")
    results = []
    if not groups:
        return results

    with tempfile.TemporaryDirectory() as temp_dir:
        temp_dir = Path(temp_dir)
        for index, (port, ips) in enumerate(groups.items(), 1):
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
            with output_file.open("a", encoding="utf-8") as output:
                output.write(log_text)
                output.write("\n")
            if returncode != 0:
                raise RuntimeError(f"端口 {port} 测速失败（退出码 {returncode}）：{log_text.strip()}")
            rows = read_cloudflarest_csv(csv_file, port)
            results.extend(rows)
            progress(f"端口 {port} 测速完成，得到 {len(rows)} 个有效节点。")
    return results
