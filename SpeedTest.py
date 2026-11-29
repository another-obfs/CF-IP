import threading
from queue import Queue, Empty
import os
import tempfile
import shutil

from text_io import read_text_with_fallback
from speedtest_process import run_cloudflarest
from app_paths import APP_DIR

def run_command(ip_port: str, output_file: str) -> None:
    run_cloudflarest(
        ip_port,
        output_file,
        "https://speed.cloudflare.com/__down?bytes=10000000",
        latency_limit=5000,
        extra_args=("-dn", "20", "-p", "20"),
    )

def worker(queue: Queue, output_dir: str) -> None:
    while True:
        try:
            ip_port = queue.get_nowait()
        except Empty:
            return
        try:
            temp_file = os.path.join(output_dir, f"output_{ip_port.replace(':', '_')}.txt")
            run_command(ip_port, temp_file)
        finally:
            queue.task_done()

def main() -> None:
    os.chdir(str(APP_DIR))
    input_file = '06-提取反代了CF的ip及端口.txt'
    output_file = '08-针对性测速结果完整文件.txt'
    max_threads = 50  # 并行测速的数量

    queue = Queue()
    threads = []
    output_dir = tempfile.mkdtemp()
    print(f"临时测速结果文件夹路径: {output_dir}")

    with open(input_file, 'r') as file:
        for line in file:
            line = line.strip()
            if line:
                queue.put(line)

    for _ in range(min(max_threads, queue.qsize())):
        thread = threading.Thread(target=worker, args=(queue, output_dir))
        thread.start()
        threads.append(thread)

    for thread in threads:
        thread.join()

    # 顺序合并临时文件
    temp_files = sorted(os.listdir(output_dir))
    with open(output_file, 'w', encoding='utf-8') as outfile:
        for filename in temp_files:
            outfile.write(read_text_with_fallback(os.path.join(output_dir, filename)))
            outfile.write('\n')

    shutil.rmtree(output_dir, ignore_errors=True)

if __name__ == "__main__":
    main()
