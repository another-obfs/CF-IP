import os

from app_paths import APP_DIR
from grouped_speedtest import run_grouped_speedtest


def main():
    os.chdir(str(APP_DIR))
    results = run_grouped_speedtest(
        "06-提取反代了CF的ip及端口.txt",
        "08-针对性测速结果完整文件.txt",
        "https://speed.cloudflare.com/__down?bytes=10000000",
        latency_limit=5000,
        extra_args=("-dn", "20", "-p", "20"),
    )
    print(f"测速完成，共得到 {len(results)} 个有效节点。")


if __name__ == "__main__":
    main()
