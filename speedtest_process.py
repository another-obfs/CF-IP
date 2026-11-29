import subprocess
import threading

_ACTIVE_PROCESSES = set()
_PROCESS_LOCK = threading.Lock()


def build_cloudflarest_command(ip, port, url, latency_limit=6000, extra_args=()):
    """Build an argument list without cmd.exe interpreting the URL."""
    command = [
        "CloudflareST.exe",
        "-ip", str(ip),
        "-tp", str(port),
        "-url", url,
        "-o", "",
        "-tl", str(latency_limit),
    ]
    command.extend(extra_args)
    return command


def run_cloudflarest(ip_port, output_file, url, timeout=20, latency_limit=6000, extra_args=()):
    ip, port = ip_port.rsplit(":", 1)
    command = build_cloudflarest_command(ip, port, url, latency_limit, extra_args)
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    with open(output_file, "wb") as output:
        process = subprocess.Popen(
            command,
            shell=False,
            stdout=output,
            stderr=subprocess.STDOUT,
            creationflags=creationflags,
        )
        with _PROCESS_LOCK:
            _ACTIVE_PROCESSES.add(process)
        try:
            try:
                process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
        finally:
            with _PROCESS_LOCK:
                _ACTIVE_PROCESSES.discard(process)
    return process.returncode


def stop_all_speedtests():
    """Terminate all active CloudflareST processes during shutdown."""
    with _PROCESS_LOCK:
        processes = list(_ACTIVE_PROCESSES)
    for process in processes:
        if process.poll() is None:
            try:
                process.terminate()
            except OSError:
                pass
