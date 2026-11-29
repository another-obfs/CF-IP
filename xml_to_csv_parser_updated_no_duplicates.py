import argparse
import csv
import ipaddress
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET

from result_export import atomic_text_output


def _read_xml(xml_file):
    try:
        root = ET.parse(xml_file).getroot()
    except ET.ParseError as error:
        raise ValueError(f"{xml_file} 的 XML 格式有误：{error}") from error
    if root.tag != "nmaprun":
        raise ValueError(f"{xml_file} 的根元素必须是 <nmaprun>。")

    for index, host in enumerate(root.findall("host"), 1):
        ports = host.findall("ports/port")
        if not ports:
            continue
        addresses = host.findall("address")
        address = next((item.get("addr", "") for item in addresses if item.get("addrtype") != "mac"), "")
        try:
            ip = ipaddress.ip_address(address)
        except ValueError as error:
            raise ValueError(f"{xml_file} 的第 {index} 个主机没有有效的 IP 地址：{address!r}") from error
        for port in ports:
            value = port.get("portid", "")
            if not re.fullmatch(r"[0-9]{1,5}", value) or int(value) > 65535:
                raise ValueError(f"{xml_file} 的第 {index} 个主机有无效端口：{value!r}")
            yield ip, int(value)


def convert_xml(input_path, output_csv):
    """Convert a file or a directory of scan XML files to a single deduplicated CSV."""
    input_path = Path(input_path)
    if input_path.is_dir():
        xml_files = sorted(path for path in input_path.iterdir() if path.is_file() and path.suffix.lower() == ".xml")
        if not xml_files:
            raise ValueError(f"目录中没有 XML 文件：{input_path}")
    else:
        xml_files = [input_path]

    output_path = Path(output_csv).resolve()
    if any(xml_file.resolve() == output_path for xml_file in xml_files):
        raise ValueError(f"输出文件不能覆盖输入 XML：{output_csv}")
    data = {endpoint for xml_file in xml_files for endpoint in _read_xml(xml_file)}
    sorted_data = sorted(data, key=lambda endpoint: (endpoint[0].version, int(endpoint[0]), endpoint[1]))
    with atomic_text_output(output_csv, encoding="gbk", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["IP 地址", "端口号"])
        writer.writerows(sorted_data)
    return len(sorted_data)


def parse_xml_and_save_to_csv(xml_file, csv_file):
    return convert_xml(xml_file, csv_file)


def process_directory(directory, output_csv):
    return convert_xml(directory, output_csv)


def main(argv=None):
    parser = argparse.ArgumentParser(description="将扫描 XML 文件或目录转换为一份 CSV。")
    parser.add_argument("input", metavar="输入目录或XML文件")
    parser.add_argument("output", metavar="输出CSV文件")
    args = parser.parse_args(argv)
    try:
        count = convert_xml(args.input, args.output)
    except (OSError, ValueError) as error:
        print(f"转换失败：{error}", file=sys.stderr)
        return 1
    print(f"已写入 {count} 条地址和端口到 {args.output}。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
