from dpi import DPI_SCALE
from app_paths import APP_DIR
import os
os.chdir(str(APP_DIR))
import tkinter as tk
from tkinter import ttk
import tkinter.scrolledtext as scrtext
from tkinter import Listbox, messagebox, END, Scrollbar, PhotoImage
import subprocess, threading, ipaddress, webbrowser
import csv, requests, time
from concurrent.futures import ThreadPoolExecutor, as_completed
import re
from datetime import datetime, timedelta
from pathlib import Path

from result_export import RESULT_DIR, atomic_text_output, export_ip_port_results, normalize_result_filename
from authorized_targets import read_scope, require_endpoints, require_speedtest_url
from filter import parse_legacy_speedtest_results, write_speedtest_csv
from speedtest_process import stop_all_speedtests
from grouped_speedtest import run_grouped_speedtest
from ui_bridge import post_ui, poll_ui_queue
from scan_validation import is_windows_admin, validate_port_ranges, validate_rate
from scan_output import scan_xml_destination, temporary_scan_xml
from xml_to_csv_parser_updated_no_duplicates import convert_xml

_DIRECT_SESSIONS = threading.local()
CANDIDATE_FILE = "06-提取反代了CF的ip及端口.txt"
SCAN_CSV = "05-可视化扫描结果.csv"
MASSCAN_EXECUTABLE = APP_DIR / "masscan.exe"
NEW_LINK = "<输入 HTTPS 测速链接>"


def get_direct_session():
    session = getattr(_DIRECT_SESSIONS, "session", None)
    if session is None:
        session = requests.Session()
        session.trust_env = False
        _DIRECT_SESSIONS.session = session
    return session


def xml_2_csv(xml_file, csv_file):
    try:
        count = convert_xml(xml_file, csv_file)
        display2(f"XML 转换完成，已向 {csv_file} 写入 {count} 条记录。")
        return True
    except (OSError, ValueError) as e:
        display2(f"1、发生错误：{e}")
        return False


def check_port(ip: str, port: int) -> str:
    """
    向给定IP和端口发送GET请求，返回特定响应或超时指示。

    参数:
    ip: 表示IP地址的字符串。
    port: 表示端口号的整数。

    返回候选、未匹配、超时或请求失败。只检查 HTTP 响应正文。
    """
    url = f"http://{ip}:{port}/cdn-cgi/trace"
    try:
        response = get_direct_session().get(url, timeout=1.5, allow_redirects=False)
        if "400 The plain HTTP request was sent to HTTPS port" in response.text and "cloudflare" in response.text or "visit_scheme=http" in response.text:
            return "candidate"
        return "unmatched"
    except requests.exceptions.Timeout:
        return "timeout"
    except requests.exceptions.RequestException:
        return "failed"


def scan_ports(file_path: str) -> bool:
    """Read CSV with the standard library and check each IP:port."""
    with open(file_path, "r", encoding="gbk", newline="") as csv_file:
        reader = csv.reader(csv_file)
        next(reader, None)
        rows = [(row[0], row[1]) for row in reader if len(row) >= 2]
    require_endpoints(rows, scope_for_run)

    total_rows = len(rows)
    if total_rows == 0:
        display2("05-可视化扫描结果.csv 中没有可检测的 IP 和端口。")
        return False
    progress_start = 20
    progress_end = 75
    counts = dict.fromkeys(("candidate", "timeout", "failed", "unmatched"), 0)
    with atomic_text_output(CANDIDATE_FILE, encoding="utf-8", newline="\n") as file:
        with ThreadPoolExecutor(max_workers=64) as executor:
            for start in range(0, total_rows, 100):
                progress = progress_start + (progress_end - progress_start) * start / total_rows
                set_progress(progress)
                if stop_event.is_set():
                    raise InterruptedError("已停止候选检查。")
                batch = rows[start:start + 100]
                futures = {executor.submit(check_port, row[0], row[1]): row for row in batch}
                for future in as_completed(futures):
                    if stop_event.is_set():
                        raise InterruptedError("已停止候选检查。")
                    ip_port = futures[future]
                    result = future.result()
                    counts[result] += 1
                    if result == "candidate":
                        file.write(f"{ip_port[0]}:{ip_port[1]}\n")
                time.sleep(0.01)
    set_progress(progress_end)
    display2(
        f"候选 {counts['candidate']}，超时 {counts['timeout']}，请求失败 {counts['failed']}，"
        f"未匹配 {counts['unmatched']}。仅依据 HTTP 正文，未验证 TLS 或站点身份。"
    )
    return True


def txt_2_csv(txt_file, csv_file):
    data = set()
    try:
        with open(txt_file, "r") as file:
            for line in file:
                line = line.strip()
                if line:
                    ip, port = line.split(":")
                    data.add((ip, port))

        sorted_data = sorted(data, key=lambda x: (ipaddress.ip_address(x[0]), int(x[1])))
        with atomic_text_output(csv_file, encoding="gbk", newline="") as file:
            writer = csv.writer(file)
            writer.writerow(["IP 地址", "候选端口"])
            writer.writerows(sorted_data)
        display2(f"3、txt可视化为csv文件完成，数据已成功写入 {csv_file}")
        return True
    except Exception as e:
        display2(f"3、发生了一个错误: {e}")
        return False


def run_speed_test(input_file, output_file):
    display2("按端口分组调用 CloudflareST，逐组测速并读取结构化 CSV。")
    return run_grouped_speedtest(
        input_file,
        output_file,
        speedtest_url_for_run,
        authorized_scope=scope_for_run,
        progress=display2,
        should_stop=stop_event.is_set,
    )


def sort_key(item):
    """根据IP地址和端口号进行排序。"""
    ip, port = item[0], int(item[-1])
    return tuple((int(part) for part in ip.split("."))) + (port,)


speedtest_url_for_run = ""
xml_file_for_run = ""
result_filename_for_run = ""
scope_for_run = ()


def prepare_run_context():
    """Capture Tk variables on the UI thread before starting worker threads."""
    global speedtest_url_for_run, xml_file_for_run, result_filename_for_run, scope_for_run
    speedtest_url_for_run = require_speedtest_url(link_combobox.get().strip())
    scope_for_run = read_scope(txt.get("1.0", tk.END).splitlines())
    xml_file_for_run = selected_xml_file.get()
    result_filename_for_run = massnametext.get().strip()
    if not result_filename_for_run and xml_file_for_run and os.path.isfile(xml_file_for_run):
        result_filename_for_run = os.path.splitext(os.path.basename(xml_file_for_run))[0]


def confirm_network_task():
    try:
        prepare_run_context()
    except ValueError as error:
        messagebox.showerror("无法开始", str(error))
        return False
    return messagebox.askokcancel(
        "确认授权范围",
        "确认目标在第一页填写的自有或明确获授权的范围内，且已获准使用当前 HTTPS 测速链接。",
    )


def current_result_filename():
    return result_filename_for_run


def _set_task_buttons(running):
    state = "disabled" if running or closing else "normal"
    for button in (scanbtn, start_all_button, run_from_middle_button, convert_xml_button):
        button.config(state=state)


def set_task_running(running):
    global task_running
    task_running = running
    post_ui(_set_task_buttons, running)


def filter(input_file, output_file):
    global structured_speedtest_results
    header = ["IP地址", "已发送", "已接收", "丢包率", "平均延迟(ms)", "下载速度(MB/s)", "端口号"]
    if structured_speedtest_results is not None:
        data = [list(row) for row in structured_speedtest_results]
    else:
        data = parse_legacy_speedtest_results(input_file)

    data.sort(key=sort_key)
    result_name = normalize_result_filename(current_result_filename())
    write_speedtest_csv(output_file, data, header=header)
    ip_port_output_path = export_ip_port_results(data, result_name)
    display2(f"5、测速结果可视化提取完成，数据已成功写入 {output_file}")
    if ip_port_output_path is not None:
        display2(f"IP:端口结果已写入 {ip_port_output_path}")
    elif (RESULT_DIR / result_name).is_file():
        display2(f"本次未生成 {result_name}。磁盘上的同名文件为先前结果。")
    else:
        display2("未找到有效节点，未生成 IP:端口 结果文件。")
    display2(" ")

    if len(data) != 0:
        display2(f"收到 {len(data)} 条测速记录。测速结果不验证站点身份。")
        display2(" ")
        col_widths = [17, 7, 7, 9, 12, 15, 6]
        col_widths2 = [15, 5, 5, 7, 9, 12, 6]
        display2(format_row(header, col_widths2))
        for item in data:
            display2(format_row(item, col_widths))
    else:
        display2("本次没有可导出的正速度记录。")
        display2(" ")

    for row in data:
        post_ui(treeview.insert, "", tk.END, values=row)


def _display(message):
    txt_output.insert(END, message)
    txt_output.see(END)


def display(message):
    post_ui(_display, message)


def _display_scan_waiting(message):
    if txt_output.size() > 0:
        if txt_output.get(txt_output.size() - 1).startswith("rate:  0.00-kpps, 100.00% done, waiting"):
            txt_output.delete(txt_output.size() - 1)
    _display(message)


def display_scan_waiting(message):
    post_ui(_display_scan_waiting, message)


def set_progress(value):
    post_ui(progress_var.set, value)


def set_scan_progress(value):
    post_ui(scan_progress_var.set, value)


def display_masscan_output(lines):
    current_sec = None
    no_1_line = True
    for line in lines:
        match = re.search(r"(\d+\.\d+)% done", line)
        if match:
            set_scan_progress(float(match.group(1)))
            if "100.00% done, waiting " in line:
                if no_1_line:
                    no_1_line = False
                    display(" ")
                else:
                    sec = line.split("waiting ", 1)[1].split("-secs", 1)[0].strip()
                    if sec == "-1":
                        sec = "0"
                    if sec != current_sec:
                        current_sec = sec
                        display_scan_waiting(line.replace("waiting -1-secs", "waiting 0-secs"))
            else:
                display(line)
            continue
        timestamp = re.search(r" at (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) GMT", line)
        if timestamp:
            time_str = timestamp.group(1)
            date_format = "%Y-%m-%d %H:%M:%S"
            try:
                china_time = datetime.strptime(time_str, date_format) + timedelta(hours=8)
            except ValueError:
                pass
            else:
                line = line.replace(time_str, china_time.strftime(date_format)).replace("GMT", "CST")
        display(line)


def terminate_scan(process):
    if process is not None and process.poll() is None:
        try:
            process.terminate()
        except OSError:
            if process.poll() is None:
                raise


def run_masscan_and_update_output(ranges_str, massp, massrt, destination):
    global global_masscan_process
    with temporary_scan_xml(destination) as output:
        if scan_stop_event.is_set():
            return
        process = subprocess.Popen(
            [str(MASSCAN_EXECUTABLE), ranges_str, "-p", massp, "--rate", massrt, "-oX", str(output.path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        global_masscan_process = process
        try:
            if scan_stop_event.is_set():
                terminate_scan(process)
            display_masscan_output(process.stdout)
            exit_code = process.wait()
            if scan_stop_event.is_set():
                display("扫描已取消。")
                return
            if exit_code != 0:
                raise RuntimeError(f"扫描程序退出码为 {exit_code}。")
            generated_xml = output.publish().name
            display(f"扫描完成，已生成 {generated_xml}。")
            post_ui(update_xml_file_list, select_latest=True, selected_file=generated_xml)
        finally:
            try:
                terminate_scan(process)
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            finally:
                process.stdout.close()
                global_masscan_process = None


def preflight_masscan():
    if not MASSCAN_EXECUTABLE.is_file():
        display("未找到程序目录中的 masscan.exe。仅转换 XML 无需此组件。")
        return False
    if not is_windows_admin():
        display("Masscan 需要管理员权限。请右键程序，选择“以管理员身份运行”。")
        return False
    try:
        result = subprocess.run(
            [str(MASSCAN_EXECUTABLE), "--iflist"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            encoding="gbk",
            errors="replace",
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if result.returncode != 0 or not re.search(r"(?m)^\s*\d+\s+\S+.*\(", result.stdout):
            display("自检未找到可用网卡。请检查 Npcap 和当前权限。")
            display(result.stdout)
            return False
    except (OSError, subprocess.TimeoutExpired) as e:
        display(f"Masscan/Npcap 自检失败：{e}")
        return False
    return True


def Startmasscan():
    if task_running:
        display("已有任务正在运行，请先等待完成或停止当前任务。")
        return
    txt_output.focus_set()
    massp = massporttext.get()
    massrt = massratetext.get()
    custom_name = massnametext.get().strip()
    try:
        scope = read_scope(txt.get("1.0", tk.END).splitlines())
        ranges_str = " ".join(str(network) for network in dict.fromkeys(scope))
        validate_port_ranges(massp)
        validate_rate(massrt)
        destination = scan_xml_destination(APP_DIR, custom_name or datetime.now().strftime("scan-%Y%m%d-%H%M%S"))
        if destination.exists():
            raise FileExistsError(f"已存在 {destination.name}，请指定另一个结果文件名。")
    except (OSError, ValueError) as e:
        display(str(e))
        return
    if not messagebox.askokcancel("确认授权范围", "确认仅扫描上方填写的自有或明确获授权的 IP 范围。"):
        return
    scan_stop_event.clear()
    set_task_running(True)
    try:
        threading.Thread(target=masscan_worker, args=(ranges_str, massp, massrt, destination)).start()
    except RuntimeError as e:
        set_task_running(False)
        display(f"扫描启动失败：{e}")


def masscan_worker(ranges_str, massp, massrt, destination):
    try:
        if not scan_stop_event.is_set() and preflight_masscan():
            run_masscan_and_update_output(ranges_str, massp, massrt, destination)
    except (OSError, RuntimeError, ValueError) as e:
        display(f"扫描执行失败：{e}")
    finally:
        set_task_running(False)


def stop_masscan():
    scan_stop_event.set()
    try:
        terminate_scan(global_masscan_process)
    except OSError as error:
        display(f"停止扫描时出错：{error}")


def cleanGui():
    if massporttext.get() == "" and massratetext.get() == "":
        display("已全部清空，请勿重复操作！")
    else:
        txt.delete("0.0", END)
        massporttext.set("")
        massratetext.set("")
        display("已全部清空")


def cleanRanges():
    txt.delete("0.0", END)
    display("IP段已清空")


def openExplorer():
    current_file = os.path.realpath(__file__)
    folder = os.path.dirname(current_file)
    subprocess.run(["explorer", folder])


def openResultFolder():
    RESULT_DIR.mkdir(parents=True, exist_ok=True)
    subprocess.run(["explorer", str(RESULT_DIR.resolve())])


def open_link():
    webbrowser.open_new("https://github.com/EzXxY/CF-IP")


def load_text_from_file(file_path, default_value):
    if os.path.exists(file_path):
        with open(file_path, "r") as file:
            return file.read().strip()
    return default_value


def save_text_to_file(file_path, text):
    with open(file_path, "w") as file:
        file.write(text)


def init_port_entry(entry):
    default_ports = load_text_from_file("port_ranges.txt", "443")
    entry.set(default_ports)


def list_xml_files(path):
    """ 列出指定路径下的所有 XML 文件并按最后修改时间排序 """
    candidates = []
    for file in Path(path).glob("*.xml"):
        try:
            if file.is_file():
                candidates.append((file.stat().st_mtime, file.name))
        except FileNotFoundError:
            continue
    return [name for _, name in sorted(candidates, reverse=True)]


def update_xml_file_list(select_latest=False, selected_file=None):
    """更新 XML 列表，并在扫描完成或进入第二页时选择最新结果。"""
    new_xml_files = list_xml_files(".")
    if not new_xml_files:
        new_xml_files = ["没有找到 XML 文件"]
    menu = xml_file_option_menu["menu"]
    menu.delete(0, "end")
    for file in new_xml_files:
        menu.add_command(label=file, command=lambda value=file: selected_xml_file.set(value))

    if selected_file in new_xml_files:
        selected_xml_file.set(selected_file)
    elif select_latest or selected_xml_file.get() not in new_xml_files:
        selected_xml_file.set(new_xml_files[0])


def load_links():
    try:
        lines = Path("links.txt").read_text(encoding="utf-8-sig").splitlines()
    except (OSError, UnicodeError):
        return [], ""
    links = []
    selected = ""
    for line in lines:
        line = line.strip()
        if line.startswith("selected:"):
            selected = line[len("selected:"):]
            continue
        try:
            link = require_speedtest_url(line)
        except ValueError:
            continue
        if link not in links:
            links.append(link)
    return links, selected if selected in links else ""


def save_links():
    links = [link for link in link_combobox["values"] if link != NEW_LINK]
    selected = link_combobox.get()
    config_path = Path("links.txt")
    if links or config_path.exists():
        with atomic_text_output(config_path, encoding="utf-8", newline="\n") as file:
            file.writelines(f"{link}\n" for link in links)
            if selected in links:
                file.write(f"selected:{selected}\n")


def link_selected(event):
    if link_combobox.get() == NEW_LINK:
        link_combobox.set("")
    link_combobox.config(state="normal")


def update_or_add_link(*args):
    try:
        link = require_speedtest_url(link_combobox.get().strip())
        links = [item for item in link_combobox["values"] if item != NEW_LINK]
        if link not in links:
            links.append(link)
        link_combobox["values"] = (*links, NEW_LINK)
        link_combobox.set(link)
        save_links()
    except (OSError, ValueError) as error:
        messagebox.showerror("无法保存链接", str(error))


def delete_link(event):
    selected = link_combobox.get()
    links = [item for item in link_combobox["values"] if item != NEW_LINK]
    if selected in links:
        links.remove(selected)
        link_combobox["values"] = (*links, NEW_LINK)
        link_combobox.set("")
        try:
            save_links()
        except OSError as error:
            messagebox.showerror("无法保存链接", str(error))


def display2(str):
    """ 更新 txt2_output 的内容 """
    post_ui(_display2, str)


def _display2(message):
    txt2_output.insert(tk.END, message + "\n")
    txt2_output.see(tk.END)


def format_row(row, col_widths):
    """ 格式化行，使每列对齐 """
    return "".join((word.ljust(width) for word, width in zip(row, col_widths)))


def execute_step_1():
    try:
        if not xml_2_csv(xml_file_for_run, SCAN_CSV):
            return False
        display2(" ")
        set_progress(20)
        time.sleep(1)
        return True
    except Exception as e:
        display2(f"执行步骤 1 时出错: {e}")
        return False


def execute_step_2():
    try:
        if not scan_ports(SCAN_CSV):
            return False
        display2(" ")
        time.sleep(1)
        return True
    except InterruptedError as e:
        display2(str(e))
        return False
    except Exception as e:
        display2(f"执行步骤 2 时出错: {e}")
        return False


def execute_step_3():
    try:
        if not txt_2_csv(CANDIDATE_FILE, "07-提取反代了CF的ip及端口.csv"):
            return False
        display2(" ")
        set_progress(80)
        time.sleep(1)
        return True
    except Exception as e:
        display2(f"执行步骤 3 时出错: {e}")
        return False


def execute_step_4():
    try:
        global structured_speedtest_results
        structured_speedtest_results = run_speed_test(CANDIDATE_FILE, "08-针对性测速结果完整文件.txt")
        display2(" ")
        set_progress(99)
        time.sleep(1)
        return True
    except InterruptedError as e:
        display2(str(e))
        return False
    except Exception as e:
        display2(f"执行步骤 4 时出错: {e}")
        return False


def execute_step_5():
    try:
        filter("08-针对性测速结果完整文件.txt", "09-最终可视化测试结果.csv")
        display2(" ")
        set_progress(100)
        time.sleep(1)
        return True
    except Exception as e:
        display2(f"执行步骤 5 时出错: {e}")
        return False


def convert_selected_xml():
    if task_running:
        return
    xml_file = selected_xml_file.get()
    if not os.path.isfile(xml_file):
        messagebox.showerror("无法转换", "请先选择 XML 文件。")
        return
    set_task_running(True)

    def convert():
        try:
            set_progress(100 if xml_2_csv(xml_file, SCAN_CSV) else 0)
        finally:
            set_task_running(False)

    try:
        threading.Thread(target=convert).start()
    except RuntimeError as error:
        set_task_running(False)
        display2(f"无法启动转换：{error}")


def start_execution():
    global structured_speedtest_results
    if task_running:
        display2("已有任务正在运行，请勿重复启动。")
        return
    xml_file = selected_xml_file.get()
    if not xml_file or not os.path.isfile(xml_file):
        set_progress(0)
        display2("未选择有效的 XML 文件，一键运行已取消。请先在 2-1 中选择扫描结果。")
        messagebox.showerror("无法开始", "请先在 2-1 中选择有效的 XML 扫描结果文件。")
        return
    if not confirm_network_task():
        return
    structured_speedtest_results = None

    for item in treeview.get_children():
        treeview.delete(item)

    txt2_output.focus_set()
    stop_event.clear()
    set_task_running(True)
    try:
        threading.Thread(target=execute_steps_in_thread).start()
    except Exception as e:
        set_task_running(False)
        display2(f"执行步骤启动失败: {e}")


def execute_steps_in_thread():
    try:
        for execute_step in (execute_step_1, execute_step_2, execute_step_3, execute_step_4, execute_step_5):
            if stop_event.is_set():
                return
            if not execute_step():
                set_progress(0)
                display2("流程已停止，请根据上方错误信息处理后重试。")
                return
    except Exception as e:
        set_progress(0)
        display2(f"执行步骤时出错: {e}")
    finally:
        set_task_running(False)


def stop_execution():
    stop_event.set()
    display2("强制停止命令已发出！")
    display2(" ")
    display2("若已运行到第 4 步，则需等待 10 秒左右结束所有已发出的批量精准化测速进程~")
    display2(" ")


def run_from_middle_execution():
    global structured_speedtest_results
    if task_running:
        display2("已有任务正在运行，请勿重复启动。")
        return
    if not confirm_network_task():
        return
    structured_speedtest_results = None
    for item in treeview.get_children():
        treeview.delete(item)

    txt2_output.focus_set()
    stop_event.clear()
    set_task_running(True)
    try:
        threading.Thread(target=execute_steps_in_thread2).start()
    except Exception as e:
        set_task_running(False)
        display2(f"执行步骤启动失败: {e}")


def execute_steps_in_thread2():
    try:
        set_progress(80)
        for execute_step in (execute_step_4, execute_step_5):
            if stop_event.is_set():
                return
            if not execute_step():
                set_progress(0)
                display2("流程已停止，请根据上方错误信息处理后重试。")
                return
    except Exception as e:
        set_progress(0)
        display2(f"执行步骤时出错: {e}")
    finally:
        set_task_running(False)


def on_treeview_select(event):
    copy_to_clipboard()


def copy_to_clipboard():
    selected_items = treeview.selection()
    if not selected_items:
        return
    selected_item = selected_items[0]
    ip_address = treeview.item(selected_item, "values")[0]
    port = treeview.item(selected_item, "values")[6]
    root.clipboard_clear()
    root.clipboard_append(f"{ip_address}:{port}")
    display2(f"已复制 {ip_address}:{port} 到剪贴板。")
    display2(" ")


def ip_key(ip):
    return [int(x) for x in ip.split(".")]


def sort_ip(treeview, col, reverse):
    l = [(ip_key(treeview.set(k, col)), int(treeview.set(k, "端口号")), k) for k in treeview.get_children("")]
    l.sort(reverse=reverse)
    for index, (val, port, k) in enumerate(l):
        treeview.move(k, "", index)


def sort_delay(treeview, col, reverse):
    l = [(float(treeview.set(k, col)), ip_key(treeview.set(k, "IP地址")), int(treeview.set(k, "端口号")), k) for k in treeview.get_children("")]
    l.sort(reverse=reverse)
    for index, (val, ip, port, k) in enumerate(l):
        treeview.move(k, "", index)


def sort_speed(treeview, col, reverse):
    l = [(float(treeview.set(k, col)), float(treeview.set(k, "平均延迟(ms)")), ip_key(treeview.set(k, "IP地址")), int(treeview.set(k, "端口号")), k) for k in treeview.get_children("")]
    l.sort(reverse=reverse)
    for index, (val, delay, ip, port, k) in enumerate(l):
        treeview.move(k, "", index)


def sort_port(treeview, col, reverse):
    l = [(int(treeview.set(k, col)), ip_key(treeview.set(k, "IP地址")), k) for k in treeview.get_children("")]
    l.sort(reverse=reverse)
    for index, (port, ip, k) in enumerate(l):
        treeview.move(k, "", index)


def treeview_sort_column(tv, col, reverse):
    if col == "IP地址":
        sort_ip(tv, col, reverse)
    elif col == "平均延迟(ms)":
        sort_delay(tv, col, reverse)
    elif col == "下载速度(MB/s)":
        sort_speed(tv, col, reverse)
    elif col == "端口号":
        sort_port(tv, col, reverse)


def sort_data(event):
    global sort_id
    if len(treeview.get_children()) < 2:
        return
    if treeview.identify("region", event.x, event.y) != "heading":
        return

    column_index = treeview.identify_column(event.x).lstrip("#")
    columns = {
        "1": (1, "IP地址", False, "已按照 IP地址 由小到大排序。", "已按照 IP地址 由大到小排序。"),
        "5": (5, "平均延迟(ms)", False, "已按照 平均延迟 由小到大排序。", "已按照 平均延迟 由大到小排序。"),
        "6": (6, "下载速度(MB/s)", True, "已按照 下载速度 由大到小排序。", "已按照 下载速度 由小到大排序。"),
        "7": (7, "端口号", False, "已按照 端口号 由小到大排序。", "已按照 端口号 由大到小排序。"),
    }
    if column_index not in columns:
        return

    column_id, column_name, first_reverse, first_message, second_message = columns[column_index]
    if sort_id != column_id:
        treeview_sort_column(treeview, column_name, first_reverse)
        display2(first_message)
        sort_id = column_id
    else:
        treeview_sort_column(treeview, column_name, not first_reverse)
        display2(second_message)
        sort_id = -column_id
    display2(" ")


def expand_result_table():
    global result_table_resize_passes
    if result_table_resize_passes >= 3:
        return
    root.update_idletasks()
    remaining_height = frame2.winfo_height() - pythonframe.winfo_reqheight()
    current_rows = int(treeview.cget("height"))
    row_height = treeview.winfo_height() / current_rows
    if remaining_height < row_height / 2:
        return
    extra_rows = max(1, int((remaining_height + row_height - 1) // row_height))
    treeview.configure(height=current_rows + extra_rows)
    result_table_resize_passes += 1
    root.after_idle(expand_result_table)


def on_tab_changed(event):
    selected_tab = notebook.index(notebook.select())
    if selected_tab == 0:
        txt_output.focus_set()
    elif selected_tab == 1:
        txt2_output.focus_set()
        update_xml_file_list(select_latest=True)
        root.after_idle(expand_result_table)


def on_closing():
    global closing
    if closing:
        return
    if messagebox.askokcancel("退出", "确定要退出吗？"):
        closing = True
        _set_task_buttons(True)
        try:
            save_text_to_file("port_ranges.txt", massporttext.get())
            save_links()
        except OSError as error:
            messagebox.showerror("无法保存链接", str(error))
        stop_event.set()
        stop_masscan()
        stop_all_speedtests()
        wait_for_tasks_on_close()


def wait_for_tasks_on_close():
    if task_running:
        root.after(50, wait_for_tasks_on_close)
    else:
        root.destroy()


global_masscan_process = None
task_running = False
closing = False
structured_speedtest_results = None
stop_event = threading.Event()
scan_stop_event = threading.Event()
sort_id = 0
result_table_resize_passes = 0
root = tk.Tk()
if DPI_SCALE != 1.0:
    root.tk.call("tk", "scaling", DPI_SCALE * 96.0 / 72.0)
icon = PhotoImage(file="./logo.png")
root.iconphoto(True, icon)
ww = root.winfo_screenwidth()
wh = root.winfo_screenheight()
root.title("Masscan + Python 寻找你喜欢的 CloudFlare 反代IP_v3.7.1")
window_width = int(544 * DPI_SCALE)
window_height = int(770 * DPI_SCALE)
root.geometry("%dx%d+%d+%d" % (window_width, window_height, int((ww - window_width) / 2), int((wh - window_height) / 2) - 35))
notebook = ttk.Notebook(root)
notebook.pack(expand=True, fill="both")
frame1 = ttk.Frame(notebook)
frame2 = ttk.Frame(notebook)
notebook.add(frame1, text="1. 授权范围与扫描")
notebook.add(frame2, text="2. XML 转换与候选测速")
masscanframe = ttk.Frame(frame1)
masscanframe.pack(side=(tk.BOTTOM), fill="x")
pythonframe = ttk.Frame(frame2)
pythonframe.pack(side=(tk.TOP), fill="x")
label_ip = tk.Label(frame1, text="1-1：填写自有或获授权的 IP/CIDR，每行一个。离线转换无需填写。", anchor="w")
label_ip.pack(fill="x")
txt = scrtext.ScrolledText(frame1, width=40, height=7, undo=True)
txt["font"] = ('consolas', '12')
txt.pack(fill="both")
label_output = tk.Label(frame1, text="1-2：控制台及 Masscan 扫描结果输出：", anchor="w")
label_output.pack(fill="x")
txt_output = Listbox(frame1, width=40, height=8)
txt_output["font"] = ('consolas', '9')
txt_output.pack(fill="both")
scrollbar = Scrollbar(frame1, orient="vertical", command=(txt_output.yview))
txt_output.config(yscrollcommand=(scrollbar.set))
txt_output.pack(side="left", fill="both", expand=True)
scrollbar.pack(side="right", fill="y")
txt_output.focus_set()
scan_progress_var = tk.DoubleVar()
scan_progress_bar = ttk.Progressbar(masscanframe, variable=scan_progress_var, maximum=100)
scan_progress_bar.pack(fill="x", padx=5, pady=2)
massporttext = tk.StringVar()
label_port = tk.Label(masscanframe, text="1-3：用英文逗号 ',' 单个隔开，可以添加英文短横线 '-' 连接端口范围：", anchor="w")
label_port.pack(fill="x")
init_port_entry(massporttext)
massport = ttk.Entry(masscanframe, width=15, justify="center", textvariable=massporttext)
massport.pack(expand=True, fill="x")
label_rate = tk.Label(masscanframe, text="1-4：扫描速率（每秒数据包数）", anchor="w")
label_rate.pack(fill="x")
massratetext = tk.StringVar()
massratetext.set("10000")
massrate = ttk.Entry(masscanframe, width=15, justify="center", textvariable=massratetext)
massrate.pack(expand=True, fill="x")
label_name = tk.Label(masscanframe, text="1-5：自定义扫描结果文件名（若IP地址行数过多，则需要自定义，不用加.xml，留空保持默认）：", anchor="w")
label_name.pack(fill="x")
massnametext = tk.StringVar()
massnametext.set("")
massname = ttk.Entry(masscanframe, width=15, justify="center", textvariable=massnametext)
massname.pack(expand=True, fill="x")
scanbtn = tk.Button(masscanframe, text="开始扫描", command=Startmasscan)
scanbtn.pack(expand=True, fill="x")
stop_scan_btn = tk.Button(masscanframe, text="停止扫描", command=stop_masscan)
stop_scan_btn.pack(expand=True, fill="x")
clrngsbtn = tk.Button(masscanframe, text="清空IP段", command=cleanRanges)
clrngsbtn.pack(expand=True, fill="x")
clearbtn = tk.Button(masscanframe, text="全部清空", command=cleanGui)
clearbtn.pack(expand=True, fill="x")
openexplorer = tk.Button(masscanframe, text="打开输出文件夹", command=openExplorer)
openexplorer.pack(expand=True, fill="x")
lbldata = tk.Label(masscanframe, text="默认按时间命名 XML，已有同名文件会保留。")
lbldata.pack(expand=True, fill="x")
link = tk.Label(masscanframe, text="© EzXxY", fg="blue", cursor="hand2")
link.pack()
link.bind("<Button-1>", lambda e: open_link())
xml_files = list_xml_files(".")
if not xml_files:
    xml_files = [
     "没有找到 XML 文件"]
selected_xml_file = tk.StringVar(pythonframe)
selected_xml_file.set(xml_files[0])
xml_file_label = tk.Label(pythonframe, text="2-1：选择 XML 文件（按照文件的最后修改时间，离现在由近到远排序）：", anchor="w")
xml_file_label.pack(fill="x")
xml_file_option_menu = (tk.OptionMenu)(pythonframe, selected_xml_file, *xml_files)
xml_file_option_menu.pack()
xml_file_option_menu.bind("<Button-1>", lambda e: update_xml_file_list())
start_label = tk.Label(pythonframe, text="2-2：输入有权使用的 HTTPS 测速链接。右键可删除已保存链接。", anchor="w")
start_label.pack(fill="x")
speedtest_frame = tk.Frame(pythonframe)
speedtest_frame.pack(fill="both", expand=True)
links, last_link = load_links()
selected_link = tk.StringVar(value=last_link)
link_combobox = ttk.Combobox(speedtest_frame, textvariable=selected_link, width=63)
link_combobox["values"] = (*links, NEW_LINK)
link_combobox.grid(column=0, row=0, padx=15, pady=2, sticky="ew")
link_combobox.bind("<<ComboboxSelected>>", link_selected)
link_combobox.bind("<Return>", update_or_add_link)
link_combobox.bind("<Button-3>", delete_link)
add_link_button = tk.Button(speedtest_frame, text="保存", command=update_or_add_link)
add_link_button.grid(column=1, row=0, padx=0, pady=5, sticky="w")
start_label = tk.Label(pythonframe, text="2-3：离线转换 XML，或在授权范围内检查候选和测速。", anchor="w")
start_label.pack(fill="x")
run_buttons = ttk.Frame(pythonframe)
run_buttons.pack(fill="x")
convert_xml_button = tk.Button(run_buttons, text="仅转换 XML（离线）", command=convert_selected_xml)
convert_xml_button.pack(side="left", expand=True, fill="x")
start_all_button = tk.Button(run_buttons, text="检查候选并测速", command=start_execution)
start_all_button.pack(side="left", expand=True, fill="x")
stop_execution_button = tk.Button(pythonframe, text="强制停止", command=stop_execution)
stop_execution_button.pack(expand=True, fill="x")
run_from_middle_button = tk.Button(pythonframe, text="从已有 06 候选文件测速", command=run_from_middle_execution)
run_from_middle_button.pack(expand=True, fill="x")
progress_var = tk.DoubleVar()
progress_bar = ttk.Progressbar(pythonframe, variable=progress_var, maximum=100)
progress_bar.pack(fill="x", padx=5, pady=3)
start_label = tk.Label(pythonframe, text="2-4：控制台及 Python 脚本输出：", anchor="w")
start_label.pack(fill="x")
output_frame = tk.Frame(pythonframe)
output_frame.pack(fill="both", expand=True)
txt2_output = Listbox(output_frame, width=40, height=11)
txt2_output["font"] = ('consolas', '9')
txt2_output.pack(side="left", fill="both", expand=True)
txt2_output.focus_set()
scrollbar2 = Scrollbar(output_frame, orient="vertical", command=(txt2_output.yview))
txt2_output.config(yscrollcommand=(scrollbar2.set))
scrollbar2.pack(side="right", fill="y")
start_label = tk.Label(pythonframe, text="2-5：可视化表格直接查看最终结果（支持点击第1、5、6、7列的表头排序、点击某行内容复制）：", anchor="w")
start_label.pack(fill="x")
tree_frame = tk.Frame(pythonframe)
tree_frame.pack(fill="both", expand=True)
style = ttk.Style()
style.configure("Treeview", font=('consolas', 9))
style.configure("Treeview.Heading", font=('consolas', 10))
columns = ('IP地址', '已发送', '已接收', '丢包率', '平均延迟(ms)', '下载速度(MB/s)', '端口号')
treeview = ttk.Treeview(tree_frame, columns=columns, show="headings", height=7)
column_widths = [
 120, 50, 50, 50, 90, 105, 55]
for col, col_width in zip(columns, column_widths):
    treeview.heading(col, text=col, anchor="w")
    treeview.column(col, width=int(col_width * DPI_SCALE))

scrollbar3 = ttk.Scrollbar(tree_frame, orient="vertical", command=(treeview.yview))
treeview.configure(yscrollcommand=(scrollbar3.set))
treeview.pack(side=(tk.LEFT), fill=(tk.BOTH), expand=True)
scrollbar3.pack(side=(tk.RIGHT), fill=(tk.Y))
treeview.bind("<<TreeviewSelect>>", on_treeview_select)
treeview.bind("<ButtonRelease-1>", sort_data)
open_output_folder_button = tk.Button(pythonframe, text="打开输出文件夹", command=openExplorer)
open_output_folder_button.pack(expand=True, fill="x")
open_result_folder_button = tk.Button(pythonframe, text="打开最终端口IP结果文件夹", command=openResultFolder)
open_result_folder_button.pack(expand=True, fill="x")
scan_result_label = tk.Label(pythonframe, text="【IP:端口结果复用1-5文件名，保存在：最终端口IP结果】")
scan_result_label.pack(expand=True, fill="x")
copyright_link = tk.Label(pythonframe, text="© EzXxY", fg="blue", cursor="hand2")
copyright_link.pack()
copyright_link.bind("<Button-1>", lambda e: open_link())
notebook.bind("<<NotebookTabChanged>>", on_tab_changed)
root.resizable(False, False)
root.protocol("WM_DELETE_WINDOW", on_closing)

root.after(25, poll_ui_queue, root)
root.mainloop()
# global sort_id ## Warning: Unused global
