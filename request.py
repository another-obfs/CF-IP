import argparse
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import time

import requests

from authorized_targets import read_scope, require_endpoints
from result_export import atomic_text_output


def check_port(ip, port):
    """Classify the HTTP response as a candidate, without verifying TLS identity."""
    url = f"http://{ip}:{port}/cdn-cgi/trace"
    try:
        response = requests.get(url, timeout=1.5, allow_redirects=False)
        body = response.text
        if ("400 The plain HTTP request was sent to HTTPS port" in body and "cloudflare" in body) or "visit_scheme=http" in body:
            return "candidate"
        return "unmatched"
    except requests.exceptions.Timeout:
        return "timeout"
    except requests.exceptions.RequestException:
        return "failed"


def scan_ports(file_path, authorized_scope):
    with open(file_path, "r", encoding="gbk", newline="") as csv_file:
        reader = csv.reader(csv_file)
        next(reader, None)
        rows = [(row[0], row[1]) for row in reader if len(row) >= 2]
    require_endpoints(rows, authorized_scope)

    counts = dict.fromkeys(("candidate", "timeout", "failed", "unmatched"), 0)
    with atomic_text_output("06-提取反代了CF的ip及端口.txt", encoding="utf-8", newline="\n") as file:
        for start in range(0, len(rows), 100):
            batch = rows[start:start + 100]
            with ThreadPoolExecutor() as executor:
                futures = {executor.submit(check_port, *row): row for row in batch}
                for future in as_completed(futures):
                    result = future.result()
                    counts[result] += 1
                    if result == "candidate":
                        ip, port = futures[future]
                        file.write(f"{ip}:{port}\n")
            time.sleep(0.01)
    return counts


def main(argv=None):
    parser = argparse.ArgumentParser(description="在明确授权的范围内检查 HTTP 候选。")
    parser.add_argument("--authorized-targets", required=True, type=Path, help="自有或明确获授权的 IP/CIDR 文件")
    args = parser.parse_args(argv)
    try:
        scope = read_scope(args.authorized_targets.read_text(encoding="utf-8-sig").splitlines())
        counts = scan_ports("05-可视化扫描结果.csv", scope)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(
        f"候选 {counts['candidate']}，超时 {counts['timeout']}，请求失败 {counts['failed']}，"
        f"未匹配 {counts['unmatched']}。仅依据 HTTP 正文，未验证 TLS 或站点身份。"
    )


if __name__ == "__main__":
    main()
