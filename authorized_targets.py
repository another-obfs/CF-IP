"""Validate declared target scope before a command can contact the network."""

from ipaddress import ip_address, ip_network
from urllib.parse import urlsplit


def read_scope(lines):
    networks = []
    for number, line in enumerate(lines, 1):
        target = line.partition("#")[0].strip()
        if not target:
            continue
        try:
            networks.append(ip_network(target))
        except ValueError as error:
            raise ValueError(f"授权范围第 {number} 行无效（请填写 IP 或规范 CIDR）：{target}") from error
    if not networks:
        raise ValueError("请先填写自有或明确获授权的 IP/CIDR 范围。")
    return networks


def require_endpoints(rows, scope):
    for number, (host, port) in enumerate(rows, 1):
        try:
            address = ip_address(host.strip())
            if not 1 <= int(port) <= 65535:
                raise ValueError
        except ValueError as error:
            raise ValueError(f"目标列表第 {number} 条的 IP 或端口无效。") from error
        if address.version != 4:
            raise ValueError(f"目标列表第 {number} 条不是 IPv4；当前候选检查和测速只接受 IPv4。")
        if not any(address in network for network in scope):
            raise ValueError(f"目标列表第 {number} 条超出授权范围：{address}")


def require_speedtest_url(value):
    try:
        url = urlsplit(value)
        valid = (
            value
            and not any(char.isspace() for char in value)
            and url.scheme == "https"
            and url.hostname
            and url.username is None
            and url.password is None
            and not url.fragment
            and (url.port is None or url.port > 0)
        )
    except ValueError:
        valid = False
    if not valid:
        raise ValueError("请填写自有或明确获授权的 HTTPS 测速链接（不含凭据或片段）。")
    return value


def read_endpoints(lines):
    for number, line in enumerate(lines, 1):
        target = line.strip()
        if not target:
            continue
        pair = target.rsplit(":", 1)
        if len(pair) != 2:
            raise ValueError(f"目标列表第 {number} 行缺少端口。")
        yield pair
