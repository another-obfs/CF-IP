import re
import csv
import sys
import os

from app_paths import APP_DIR
os.chdir(str(APP_DIR))

from result_export import export_ip_port_results, has_positive_speed

# 定义输入和输出文件名
input_file = "08-针对性测速结果完整文件.txt"
output_file = "09-最终可视化测试结果.csv"

# 定义CSV文件的表头
header = ["IP地址", "已发送", "已接收", "丢包率", "平均延迟", "下载速度 (MB/s)", "端口号"]

# 用于匹配IP地址和端口号的正则表达式
ip_regex = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
port_regex = r"端口：(\d+),"

# 用于存储提取的数据
data = []

# 读取results.txt文件
with open(input_file, "r", encoding="utf-8") as file:
    lines = file.readlines()

# 清理行末尾的空格
lines = [line.strip() for line in lines]

# 查找包含IP地址且最后三个数字不是0.00的行
for i, line in enumerate(lines):
    ip_match = re.search(ip_regex, line)
    if ip_match:
        ip = ip_match.group()
        values = line.split()
        if has_positive_speed(values[-1]):
            # 向上查找端口号
            port = None
            for j in range(i - 1, -1, -1):  # 从当前行向上搜索
                port_match = re.search(port_regex, lines[j])
                if port_match:
                    port = port_match.group(1)
                    break

            # 如果找到端口号，提取需要的数据
            if port:
                data.append([ip] + values[1:] + [port])
            else:
                print(f"警告：未找到IP地址 {ip} 的端口号。")

# 写入CSV文件
with open(output_file, "w", encoding="GBK", newline="") as file:
    writer = csv.writer(file)
    writer.writerow(header)
    writer.writerows(data)

# 自定义文件名作为可选的第一个命令行参数；省略时使用默认名称
custom_filename = sys.argv[1] if len(sys.argv) > 1 else ""
try:
    ip_port_output_path = export_ip_port_results(data, custom_filename)
except ValueError as e:
    raise SystemExit(str(e))

if ip_port_output_path is not None:
    print(f"提取完成！已生成 {output_file} 和 {ip_port_output_path}")
else:
    print(f"提取完成！已生成 {output_file}；未找到有效节点，未生成 IP:端口 结果文件。")
