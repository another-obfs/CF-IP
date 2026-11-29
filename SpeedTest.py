import argparse
from pathlib import Path

from app_paths import APP_DIR
from authorized_targets import read_scope
from filter import write_speedtest_csv
from grouped_speedtest import run_grouped_speedtest
from result_export import RESULT_DIR, export_ip_port_results, normalize_result_filename


def main(argv=None):
    parser = argparse.ArgumentParser(description="对明确授权范围内的已有候选进行测速。")
    parser.add_argument("--authorized-targets", required=True, type=Path, help="自有或明确获授权的 IP/CIDR 文件")
    parser.add_argument("--url", required=True, help="自有或明确获准使用的 HTTPS 测速地址")
    parser.add_argument("--result-name", default="", help="最终 IP:端口 TXT 的文件名")
    args = parser.parse_args(argv)
    try:
        scope = read_scope(args.authorized_targets.read_text(encoding="utf-8-sig").splitlines())
        result_name = normalize_result_filename(args.result_name)
        results = run_grouped_speedtest(
            APP_DIR / "06-提取反代了CF的ip及端口.txt",
            APP_DIR / "08-针对性测速结果完整文件.txt",
            args.url,
            authorized_scope=scope,
            latency_limit=5000,
            extra_args=("-dn", "20", "-p", "20"),
        )
        write_speedtest_csv(APP_DIR / "09-最终可视化测试结果.csv", results)
        exported = export_ip_port_results(results, result_name, APP_DIR / RESULT_DIR)
    except (OSError, RuntimeError, ValueError) as error:
        parser.exit(1, f"测速失败：{error}\n")
    print(f"测速完成，收到 {len(results)} 条测速记录。")
    if exported:
        print(f"IP:端口结果写入 {exported}。")
    elif (APP_DIR / RESULT_DIR / result_name).is_file():
        print(f"本次未生成 {result_name}。磁盘上的同名文件为先前结果。")


if __name__ == "__main__":
    main()
