from dpi import DPI_SCALE
from app_paths import APP_DIR
import os
os.chdir(str(APP_DIR))
import tkinter as tk
from tkinter import ttk
import tkinter.scrolledtext as scrtext
from tkinter import Listbox, messagebox, END, Scrollbar, PhotoImage
import subprocess, threading, ipaddress, webbrowser
import xml.etree.ElementTree as ET
import csv, requests, time
from concurrent.futures import ThreadPoolExecutor, as_completed
from queue import Queue, Empty
import tempfile, re, shutil
from datetime import datetime, timedelta

from result_export import RESULT_DIR, export_ip_port_results, has_positive_speed
from text_io import read_text_with_fallback
from speedtest_process import run_cloudflarest, stop_all_speedtests
from ui_bridge import post_ui, poll_ui_queue
from scan_validation import is_windows_admin, validate_port_ranges, validate_rate
from result_export import normalize_result_filename

_DIRECT_SESSIONS = threading.local()


def get_direct_session():
    session = getattr(_DIRECT_SESSIONS, "session", None)
    if session is None:
        session = requests.Session()
        session.trust_env = False
        _DIRECT_SESSIONS.session = session
    return session


def xml_2_csv(xml_file, csv_file):
    data = set()
    try:
        tree = ET.parse(xml_file)
        root1 = tree.getroot()
        for host in root1.findall("host"):
            ip_address = host.find("address").get("addr")
            ports = host.find("ports")
            if ports:
                for port in ports.findall("port"):
                    port_number = port.get("portid")
                    data.add((ip_address, port_number))

        sorted_data = sorted(data, key=lambda x: (ipaddress.ip_address(x[0]), int(x[1])))
        with open(csv_file, mode="w", newline="", encoding="GBK") as file:
            writer = csv.writer(file)
            writer.writerow(["IP 地址", "端口号"])
            writer.writerows(sorted_data)
        display2(f"1、已选的xml文件转换为csv完成，数据已成功写入 {csv_file}")
        return True
    except Exception as e:
        display2(f"1、发生错误：{e}")
        return False


def check_port(ip: str, port: int) -> str:
    """
    向给定IP和端口发送GET请求，返回特定响应或超时指示。

    参数:
    ip: 表示IP地址的字符串。
    port: 表示端口号的整数。

    返回:
    表示结果的字符串（'https_error' 或 'timeout'）。
    """
    url = f"http://{ip}:{port}/cdn-cgi/trace"
    try:
        response = get_direct_session().get(url, timeout=1.5, allow_redirects=False)
        if "400 The plain HTTP request was sent to HTTPS port" in response.text and "cloudflare" in response.text or "visit_scheme=http" in response.text:
            return "https_error"
        return
    except requests.exceptions.Timeout:
        return "timeout"
    except requests.exceptions.RequestException:
        return


def scan_ports(file_path: str) -> bool:
    """Read CSV with the standard library and check each IP:port."""
    with open(file_path, "r", encoding="gbk", newline="") as csv_file:
        reader = csv.reader(csv_file)
        next(reader, None)
        rows = [(row[0], row[1]) for row in reader if len(row) >= 2]

    total_rows = len(rows)
    if total_rows == 0:
        display2("05-可视化扫描结果.csv 中没有可检测的 IP 和端口。")
        return False
    progress_start = 20
    progress_end = 75
    with open("06-提取反代了CF的ip及端口.txt", "w") as file:
        with ThreadPoolExecutor(max_workers=64) as executor:
            for start in range(0, total_rows, 100):
                progress = progress_start + (progress_end - progress_start) * start / total_rows
                set_progress(progress)
                if stop_event.is_set():
                    display2("第 2 步查找 CloudFlare 反代IP 的过程被强制停止！")
                    display2(" ")
                    return False
                batch = rows[start:start + 100]
                futures = {executor.submit(check_port, row[0], row[1]): row for row in batch}
                for future in as_completed(futures):
                    if stop_event.is_set():
                        display2("第 2 步查找 CloudFlare 反代IP 的过程被强制停止！")
                        display2(" ")
                        return False
                    ip_port = futures[future]
                    result = future.result()
                    if result == "https_error":
                        file.write(f"{ip_port[0]}:{ip_port[1]}\n")
                time.sleep(0.01)
    set_progress(progress_end)
    display2("2、CloudFlare反代IP及端口号查找完成，数据已成功写入 06-提取反代了CF的ip及端口.txt")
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
        with open(csv_file, mode="w", newline="", encoding="GBK") as file:
            writer = csv.writer(file)
            writer.writerow(["IP 地址", "反代 CF 的端口"])
            writer.writerows(sorted_data)
        display2(f"3、txt可视化为csv文件完成，数据已成功写入 {csv_file}")
        return True
    except Exception as e:
        display2(f"3、发生了一个错误: {e}")
        return False


def run_command(ip_port: str, output_file: str) -> None:
    run_cloudflarest(ip_port, output_file, speedtest_url_for_run)


def worker(queue: Queue, output_dir: str) -> None:
    while True:
        try:
            ip_port = queue.get_nowait()
        except Empty:
            return
        try:
            if not stop_event.is_set():
                temp_file = os.path.join(output_dir, f'output_{ip_port.replace(":", "_")}.txt')
                run_command(ip_port, temp_file)
        finally:
            queue.task_done()


def run_speed_test(input_file, output_file, max_threads=50):
    queue = Queue()
    threads = []
    seen_lines = set()
    output_dir = tempfile.mkdtemp()
    try:
        display2(f"临时测速结果文件夹路径: {output_dir}")
        display2(" ")
        display2("每次并行测速50行【06-*.txt】最多20秒，可打开任务管理器查看本地网络的上下行数据情况~")
        display2(" ")
        with open(input_file, "r") as file:
            for line in file:
                stripped_line = line.strip()
                if stripped_line and stripped_line not in seen_lines:
                    queue.put(stripped_line)
                    seen_lines.add(stripped_line)

        for _ in range(min(max_threads, queue.qsize())):
            thread = threading.Thread(target=worker, args=(queue, output_dir))
            thread.start()
            threads.append(thread)

        for thread in threads:
            thread.join()

        if stop_event.is_set():
            temp_files = sorted(os.listdir(output_dir))
            with open(output_file, "w", encoding="utf-8") as outfile:
                for filename in temp_files:
                    outfile.write(read_text_with_fallback(os.path.join(output_dir, filename)))
                    outfile.write("\n")

            display2("第 4 步测速过程被强制停止，已返回最后一次测速及之前的结果文件，跳过后续测速！")
            display2(" ")
            execute_step_5()
            return output_dir
        temp_files = sorted(os.listdir(output_dir))
        with open(output_file, "w", encoding="utf-8") as outfile:
            for filename in temp_files:
                outfile.write(read_text_with_fallback(os.path.join(output_dir, filename)))
                outfile.write("\n")

        display2(f"4、批量精准本地化测速完成，数据已成功写入 {output_file}")
        return output_dir
    finally:
        shutil.rmtree(output_dir, ignore_errors=True)


def sort_key(item):
    """根据IP地址和端口号进行排序。"""
    ip, port = item[0], int(item[-1])
    return tuple((int(part) for part in ip.split("."))) + (port,)


speedtest_url_for_run = ""
xml_file_for_run = ""
result_filename_for_run = ""


def prepare_run_context():
    """Capture Tk variables on the UI thread before starting worker threads."""
    global speedtest_url_for_run, xml_file_for_run, result_filename_for_run
    speedtest_url_for_run = link_combobox.get()
    xml_file_for_run = selected_xml_file.get()
    result_filename_for_run = massnametext.get().strip()
    if not result_filename_for_run and xml_file_for_run and os.path.isfile(xml_file_for_run):
        result_filename_for_run = os.path.splitext(os.path.basename(xml_file_for_run))[0]


def current_result_filename():
    return result_filename_for_run


def _set_task_buttons(running):
    state = "disabled" if running else "normal"
    for button in (scanbtn, start_all_button, run_from_middle_button):
        button.config(state=state)


def set_task_running(running):
    global task_running
    task_running = running
    post_ui(_set_task_buttons, running)


def filter(input_file, output_file):
    header = ["IP地址", "已发送", "已接收", "丢包率", "平均延迟(ms)", "下载速度(MB/s)", "端口号"]
    ip_regex = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    port_regex = r"端口：(\d+),"
    data = []
    with open(input_file, "r", encoding="utf-8") as file:
        lines = [line.strip() for line in file.readlines()]

    for i, line in enumerate(lines):
        ip_match = re.search(ip_regex, line)
        if not ip_match:
            continue
        ip = ip_match.group()
        values = line.split()
        if not values or not has_positive_speed(values[-1]):
            continue
        port = None
        for j in range(i - 1, -1, -1):
            port_match = re.search(port_regex, lines[j])
            if port_match:
                port = port_match.group(1)
                break
        if port:
            data.append([ip] + values[1:] + [port])
        else:
            display2(f"警告：未找到IP地址 {ip} 的端口号。")

    data.sort(key=sort_key)
    with open(output_file, "w", encoding="GBK", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(header)
        writer.writerows(data)

    ip_port_output_path = export_ip_port_results(data, current_result_filename())
    display2(f"5、测速结果可视化提取完成，数据已成功写入 {output_file}")
    if ip_port_output_path is not None:
        display2(f"IP:端口结果已写入 {ip_port_output_path}")
    else:
        display2("未找到有效节点，未生成 IP:端口 结果文件。")
    display2(" ")

    if len(data) != 0:
        display2("共找到了 " + str(len(data)) + " 个 CloudFlare 反代节点，如下所示：")
        display2(" ")
        col_widths = [17, 7, 7, 9, 12, 15, 6]
        col_widths2 = [15, 5, 5, 7, 9, 12, 6]
        display2(format_row(header, col_widths2))
        for item in data:
            display2(format_row(item, col_widths))
    else:
        display2("在当前选中的xml文件中未找到CF反代节点，建议更换xml文件或测速链接后重试，请保持直连！")
        display2(" ")

    for row in load_csv_data(output_file)[1:]:
        post_ui(treeview.insert, "", tk.END, values=row)

    if os.path.exists("-tl"):
        os.remove("-tl")


def validate_ip_cidr(ip_list):
    for ip in ip_list:
        try:
            ipaddress.ip_network(ip, strict=False)
        except ValueError:
            raise ValueError(f"IP地址检验不通过: {ip}")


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


def delete_file(filename):
    try:
        filepath = os.path.join(os.getcwd(), filename)
        if os.path.exists(filepath):
            os.remove(filepath)
            display("0KB 的不完整文件 " + filename + " 已被删除。")
            display(" ")
        else:
            display("文件名太长或不符合Windows命名规范，请自定义文件名。文件：" + filename + " 未定义！")
            display(" ")
    except Exception as e:
        try:
            display("删除文件时出错: " + str(e))
            display(" ")
        finally:
            e = None
            del e


def run_masscan_and_update_output(ranges_str, massp, massrt, ranges_str_, custom_name):
    global global_masscan_process
    current_sec = None
    no_1_line = True
    output_name = custom_name or ranges_str_
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = subprocess.SW_HIDE
    p1 = subprocess.Popen(
        ["masscan.exe", ranges_str, "-p", massp, "--rate", massrt, "-oX", output_name + ".xml"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        startupinfo=startupinfo,
    )
    global_masscan_process = p1
    for line in iter(p1.stdout.readline, ""):
        match = re.search(r"(\d+\.\d+)% done", line)
        if match:
            percent_done = float(match.group(1))
            set_scan_progress(percent_done)
            if "100.00% done, waiting" in line:
                if no_1_line:
                    no_1_line = False
                    display(" ")
                else:
                    sec = line.split("waiting ")[1].split("-secs")[0].strip()
                    if sec == "-1":
                        sec = "0"
                    if sec != current_sec:
                        current_sec = sec
                        display_scan_waiting(line.replace("waiting -1-secs", "waiting 0-secs"))
            else:
                display(line)
        elif "GMT" in line:
            time_str = line.split(" at ")[1].split(" GMT")[0]
            date_format = "%Y-%m-%d %H:%M:%S"
            gmt_time = datetime.strptime(time_str, date_format)
            china_time = gmt_time + timedelta(hours=8)
            display(line.replace(time_str, china_time.strftime(date_format)).replace("GMT", "CST"))
        else:
            display(line)

    p1.stdout.close()
    exit_code = p1.wait()
    if exit_code == 0:
        display("扫描成功结束 ~ ^_^ ~")
        display(" ")
        generated_xml = output_name + ".xml"
        display(generated_xml + " 文件已生成~")
        post_ui(update_xml_file_list, select_latest=True, selected_file=generated_xml)
    else:
        display(f"扫描被手动停止！退出码：{exit_code}")
        display(" ")
        delete_file(output_name + ".xml")


def preflight_masscan():
    if not os.path.isfile("masscan.exe"):
        display("未找到 masscan.exe，请将其放在程序目录中。")
        return False
    if not is_windows_admin():
        display("Masscan 需要管理员权限。请右键程序，选择“以管理员身份运行”。")
        return False
    try:
        result = subprocess.run(
            ["masscan.exe", "--iflist"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            encoding="gbk",
            errors="replace",
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if result.returncode != 0:
            display("Npcap/WinPcap 自检失败，请安装 Npcap（勾选 WinPcap 兼容模式）后重试。")
            display(result.stdout)
            return False
    except (OSError, subprocess.TimeoutExpired) as e:
        display(f"Masscan/Npcap 自检失败: {e}")
        return False
    return True


def Startmasscan():
    global task_running
    if task_running:
        display("已有任务正在运行，请先等待完成或停止当前任务。")
        return
    txt_output.focus_set()
    original_text = txt.get("0.0", tk.END)
    seen = set()
    unique_lines = []
    for line in original_text.splitlines():
        stripped = line.strip()
        if stripped and stripped not in seen:
            seen.add(stripped)
            unique_lines.append(stripped)
    ranges_str = " ".join(unique_lines)
    ranges = [line for line in original_text.splitlines() if line.strip()]
    ranges_str0 = " ".join(ranges)
    if ranges_str0 != ranges_str:
        display("IP段有重复值或空格符号，已修改完好！")
        display(" ")
        txt.delete("0.0", END)
        txt.insert(tk.INSERT, "\n".join(unique_lines))

    massp = massporttext.get()
    massrt = massratetext.get()
    custom_name = massnametext.get().strip()
    try:
        validate_ip_cidr(ranges_str.split())
        validate_port_ranges(massp)
        validate_rate(massrt)
        if custom_name:
            normalize_result_filename(custom_name)
    except ValueError as e:
        display(e)
        return
    if not preflight_masscan():
        return

    prepare_run_context()
    display("所有的 IP 地址和参数都符合规定，可继续执行~")
    display(" ")
    ranges_str_ = ranges_str.replace("/", "_") if "/" in ranges_str else ranges_str
    output_name = custom_name or ranges_str_
    display("开始执行以下扫描命令：")
    display(f"masscan.exe {ranges_str} -p {massp} --rate {massrt} -oX {output_name}.xml")
    display(" ")
    set_task_running(True)
    try:
        thread = threading.Thread(
            target=masscan_worker,
            args=(ranges_str, massp, massrt, ranges_str_, custom_name),
        )
        thread.start()
    except Exception as e:
        set_task_running(False)
        display(f"扫描启动失败: {e}")


def masscan_worker(ranges_str, massp, massrt, ranges_str_, custom_name):
    global global_masscan_process
    try:
        run_masscan_and_update_output(ranges_str, massp, massrt, ranges_str_, custom_name)
    except Exception as e:
        display(f"扫描执行失败: {e}")
    finally:
        global_masscan_process = None
        set_task_running(False)


def stop_masscan():
    global global_masscan_process
    if global_masscan_process is not None:
        global_masscan_process.terminate()
        display(" ")
        display("扫描已被手动停止。")
        display(" ")
        global_masscan_process = None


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


def init_ip_text_box(txt):
    default_ips = load_text_from_file("ip_ranges.txt", "199.15.***.***\n199.15.**.0/24")
    txt.insert(tk.INSERT, default_ips)


def init_port_entry(entry):
    default_ports = load_text_from_file("port_ranges.txt", "22,80,443,8080,13000-14000,18080-18100")
    entry.set(default_ports)


def list_xml_files(path):
    """ 列出指定路径下的所有 XML 文件并按最后修改时间排序 """
    xml_files = [f for f in os.listdir(path) if f.endswith(".xml")]
    xml_files.sort(key=(lambda x: os.path.getmtime(os.path.join(path, x))), reverse=True)
    return xml_files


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
        with open("links.txt", "r") as file:
            lines = file.readlines()
            if not lines:
                return (
                 [
                  default_link], 0)
            links = [line.strip() for line in lines if line.strip() if not line.strip().startswith("index:")]
            last_index_line = next((line.strip() for line in lines if line.strip().startswith("index:")), "index:0")
            last_index = int(last_index_line.split(":")[1])
            return ([default_link] + [link for link in links if link != default_link], last_index)
    except FileNotFoundError:
        with open("links.txt", "w") as file:
            file.write(default_link + "\n")
        return (
         [
          default_link], 0)


def save_links():
    with open("links.txt", "w") as file:
        file.write(default_link + "\n")
        for link in link_combobox["values"]:
            if link not in ["<自定义链接>", default_link]:
                file.write(link + "\n")

        file.write(f"index:{link_combobox.current()}\n")


def link_selected(event):
    if selected_link.get() == "<自定义链接>":
        link_combobox.config(state="normal")
        link_combobox.delete(0, tk.END)
    else:
        if selected_link.get() in link_combobox["values"][:-1]:
            link_combobox.config(state="normal")
        else:
            link_combobox.config(state="readonly")


def update_or_add_link(*args):
    current_link = link_combobox.get()
    values = list(link_combobox["values"])
    if current_link == default_link or current_link == "<自定义链接>":
        return
    if current_link in values:
        existing_index = values.index(current_link)
        values[existing_index] = current_link
    else:
        custom_link_index = values.index("<自定义链接>")
        values.insert(custom_link_index, current_link)
    link_combobox["values"] = values
    link_combobox.set(current_link)
    save_links()
    link_combobox.config(state="readonly")


def delete_link(event):
    selected = link_combobox.get()
    if selected:
        if selected != "<自定义链接>":
            if selected != default_link:
                values = list(link_combobox["values"])
                current_index = values.index(selected)
                values.remove(selected)
                link_combobox["values"] = values
                next_index = min(current_index, len(values) - 2)
                link_combobox.current(next_index)
                save_links()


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
        if not xml_2_csv(xml_file_for_run, "05-可视化扫描结果.csv"):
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
        if not scan_ports("05-可视化扫描结果.csv"):
            return False
        display2(" ")
        time.sleep(1)
        return True
    except Exception as e:
        display2(f"执行步骤 2 时出错: {e}")
        return False


def execute_step_3():
    try:
        if not txt_2_csv("06-提取反代了CF的ip及端口.txt", "07-提取反代了CF的ip及端口.csv"):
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
        run_speed_test("06-提取反代了CF的ip及端口.txt", "08-针对性测速结果完整文件.txt")
        display2(" ")
        set_progress(99)
        time.sleep(1)
        return True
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


def start_execution():
    if task_running:
        display2("已有任务正在运行，请勿重复启动。")
        return
    prepare_run_context()
    xml_file = xml_file_for_run
    if not xml_file or not os.path.isfile(xml_file):
        set_progress(0)
        display2("未选择有效的 XML 文件，一键运行已取消。请先在 2-1 中选择扫描结果。")
        messagebox.showerror("无法开始", "请先在 2-1 中选择有效的 XML 扫描结果文件。")
        return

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
    if task_running:
        display2("已有任务正在运行，请勿重复启动。")
        return
    prepare_run_context()
    display2("恭喜你来尝试高级功能选项！~")
    display2(" ")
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


def load_csv_data(filename, encoding='utf-8'):
    data = []
    try:
        with open(filename, newline="", encoding=encoding) as csvfile:
            reader = csv.reader(csvfile)
            data = list(reader)
    except UnicodeDecodeError:
        with open(filename, newline="", encoding="gbk") as csvfile:
            reader = csv.reader(csvfile)
            data = list(reader)

    return data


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
    if messagebox.askokcancel("退出", "确定要退出吗？"):
        current_ips = txt.get("1.0", tk.END).strip()
        save_text_to_file("ip_ranges.txt", current_ips)
        current_ports = massporttext.get()
        save_text_to_file("port_ranges.txt", current_ports)
        save_links()
        stop_event.set()
        if global_masscan_process is not None and global_masscan_process.poll() is None:
            global_masscan_process.terminate()
        stop_all_speedtests()
        root.destroy()


global_masscan_process = None
task_running = False
stop_event = threading.Event()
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
notebook.add(frame1, text="1. Masscan 扫描自定义 IP 段所在线路开放的端口")
notebook.add(frame2, text="2. Python 寻找 CloudFlare 反代 IP:端口 并测速")
masscanframe = ttk.Frame(frame1)
masscanframe.pack(side=(tk.BOTTOM), fill="x")
pythonframe = ttk.Frame(frame2)
pythonframe.pack(side=(tk.TOP), fill="x")
label_ip = tk.Label(frame1, text="1-1：输入单个IP地址或CIDR格式IP地址，每行一个：", anchor="w")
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
init_ip_text_box(txt)
massporttext = tk.StringVar()
label_port = tk.Label(masscanframe, text="1-3：用英文逗号 ',' 单个隔开，可以添加英文短横线 '-' 连接端口范围：", anchor="w")
label_port.pack(fill="x")
init_port_entry(massporttext)
massport = ttk.Entry(masscanframe, width=15, justify="center", textvariable=massporttext)
massport.pack(expand=True, fill="x")
label_rate = tk.Label(masscanframe, text="1-4：扫描速率（默认 10000 pps；高性能网络可自行调高）：", anchor="w")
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
lbldata = tk.Label(masscanframe, text="【默认扫描结果将被保存为：“按空格隔开的每行 IP 地址”.xml】")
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
start_label = tk.Label(pythonframe, text="2-2：切换测速链接（默认的不能用时，再切换到自定义添加的链接，鼠标右击已选好链接可删除）：", anchor="w")
start_label.pack(fill="x")
speedtest_frame = tk.Frame(pythonframe)
speedtest_frame.pack(fill="both", expand=True)
default_link = "https://speed.cloudflare.com/__down?bytes=10000000"
links, last_index = load_links()
selected_link = tk.StringVar()
link_combobox = ttk.Combobox(speedtest_frame, textvariable=selected_link, width=63)
link_combobox["values"] = (*links, *('<自定义链接>', ))
link_combobox.grid(column=0, row=0, padx=15, pady=2, sticky="ew")
last_index = min(last_index, len(link_combobox["values"]) - 1)
link_combobox.bind("<<ComboboxSelected>>", link_selected)
link_combobox.current(last_index)
link_combobox.config(state="readonly")
link_combobox.bind("<Return>", update_or_add_link)
link_combobox.bind("<Button-3>", delete_link)
add_link_button = tk.Button(speedtest_frame, text="保存", command=update_or_add_link)
add_link_button.grid(column=1, row=0, padx=0, pady=5, sticky="w")
start_label = tk.Label(pythonframe, text="2-3：一键寻找 CloudFlare 反代 IP 及其端口号并针对性测速：", anchor="w")
start_label.pack(fill="x")
start_all_button = tk.Button(pythonframe, text="一键运行", command=start_execution)
start_all_button.pack(expand=True, fill="x")
stop_execution_button = tk.Button(pythonframe, text="强制停止", command=stop_execution)
stop_execution_button.pack(expand=True, fill="x")
run_from_middle_button = tk.Button(pythonframe, text="自定义'06-提取反代了CF的ip及端口.txt'，直接针对性测速（高级模式）", command=run_from_middle_execution)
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
