import subprocess
import threading
import time
from app_paths import APP_DIR

_ACTIVE_PROCESSES = set()
_PROCESS_LOCK = threading.Lock()
CLOUDFLAREST = APP_DIR / "CloudflareST.exe"


def build_cloudflarest_command(ip, port, url, latency_limit=6000, extra_args=()):
    command = [
        str(CLOUDFLAREST), "-ip", str(ip), "-tp", str(port),
        "-url", url, "-o", "", "-tl", str(latency_limit),
    ]
    command.extend(extra_args)
    return command


def build_cloudflarest_group_command(ip_file, port, url, output_csv, latency_limit=6000, extra_args=()):
    command = [
        str(CLOUDFLAREST), "-f", str(ip_file), "-tp", str(port),
        "-url", url, "-o", str(output_csv), "-tl", str(latency_limit),
    ]
    command.extend(extra_args)
    return command


def _terminate_process(process):
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def _run_process(command, output_file, timeout=20, should_stop=None):
    if should_stop is not None and should_stop():
        raise InterruptedError("测速已取消。")
    with open(output_file, "wb") as output:
        process = subprocess.Popen(
            command, shell=False, stdout=output, stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        with _PROCESS_LOCK:
            _ACTIVE_PROCESSES.add(process)
        started = time.monotonic()
        try:
            while process.poll() is None:
                if should_stop is not None and should_stop():
                    _terminate_process(process)
                    break
                try:
                    process.wait(timeout=0.25)
                    break
                except subprocess.TimeoutExpired:
                    if timeout is not None and time.monotonic() - started >= timeout:
                        _terminate_process(process)
                        break
        finally:
            with _PROCESS_LOCK:
                _ACTIVE_PROCESSES.discard(process)
    return process.returncode


def run_cloudflarest(ip_port, output_file, url, timeout=20, latency_limit=6000, extra_args=(), should_stop=None):
    ip, port = ip_port.rsplit(":", 1)
    command = build_cloudflarest_command(ip, port, url, latency_limit, extra_args)
    return _run_process(command, output_file, timeout, should_stop)


def run_cloudflarest_group(ip_file, port, url, output_csv, log_file, timeout=None, latency_limit=6000, extra_args=(), should_stop=None):
    command = build_cloudflarest_group_command(
        ip_file, port, url, output_csv, latency_limit, extra_args
    )
    return _run_process(command, log_file, timeout, should_stop)


def stop_all_speedtests():
    with _PROCESS_LOCK:
        processes = list(_ACTIVE_PROCESSES)
    for process in processes:
        if process.poll() is None:
            try:
                process.terminate()
            except OSError:
                pass
