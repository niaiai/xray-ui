from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from .models import AppConfig, Node

DNS_BOOTSTRAP_HOSTS = {
    "dns.google": (["8.8.8.8", "8.8.4.4"], ["2001:4860:4860::8888", "2001:4860:4860::8844"]),
    "dns.alidns.com": (["223.5.5.5", "223.6.6.6"], ["2400:3200::1", "2400:3200:baba::1"]),
    "one.one.one.one": (["1.1.1.1", "1.0.0.1"], ["2606:4700:4700::1111", "2606:4700:4700::1001"]),
    "cloudflare-dns.com": (
        ["104.16.249.249", "104.16.248.249"],
        ["2606:4700::6810:f8f9", "2606:4700::6810:f9f9"],
    ),
    "doh.pub": (["1.12.12.12", "120.53.53.53"], []),
    "dot.pub": (["1.12.12.12", "120.53.53.53"], []),
    "dns.quad9.net": (["9.9.9.9", "149.112.112.112"], ["2620:fe::fe", "2620:fe::9"]),
}


def _dns_hosts(servers: list[str], enable_ipv6: bool) -> dict[str, list[str]]:
    hosts: dict[str, list[str]] = {}
    for server in servers:
        hostname = urlsplit(server).hostname
        if hostname in DNS_BOOTSTRAP_HOSTS:
            ipv4, ipv6 = DNS_BOOTSTRAP_HOSTS[hostname]
            hosts[hostname] = ipv4 + ipv6 if enable_ipv6 else ipv4
    return hosts


def _unique_tag(name: str, used: set[str]) -> str:
    """保留配置名称作为标签，并为重名项追加可读序号。"""
    base = name.strip()
    tag = base
    number = 2
    while tag in used:
        tag = f"{base} ({number})"
        number += 1
    used.add(tag)
    return tag


def _stream_settings(node: Node) -> dict[str, Any]:
    stream: dict[str, Any] = {"method": node.transport, "security": node.security}
    if node.security == "tls":
        stream["tlsSettings"] = {
            "serverName": node.server_name or node.address,
            "fingerprint": node.fingerprint,
        }
        if node.alpn:
            stream["tlsSettings"]["alpn"] = node.alpn
        if node.ech_config_list:
            stream["tlsSettings"]["echConfigList"] = node.ech_config_list
        if node.pinned_peer_cert_sha256:
            stream["tlsSettings"]["pinnedPeerCertSha256"] = node.pinned_peer_cert_sha256
        if node.verify_peer_cert_by_name:
            stream["tlsSettings"]["verifyPeerCertByName"] = node.verify_peer_cert_by_name
    elif node.security == "reality":
        stream["realitySettings"] = {
            "serverName": node.server_name,
            "fingerprint": node.fingerprint,
            "password": node.public_key,
            "shortId": node.short_id,
            "spiderX": node.spider_x,
        }
        if node.mldsa65_verify:
            stream["realitySettings"]["mldsa65Verify"] = node.mldsa65_verify
    if node.transport == "websocket":
        stream["wsSettings"] = {"path": node.path or "/", "host": node.host}
    elif node.transport == "kcp":
        settings: dict[str, Any] = {}
        if node.kcp_mtu:
            settings["mtu"] = node.kcp_mtu
        if node.kcp_tti:
            settings["tti"] = node.kcp_tti
        stream["kcpSettings"] = settings
    elif node.transport == "grpc":
        stream["grpcSettings"] = {
            "serviceName": node.path,
            "authority": node.grpc_authority or node.host,
            "multiMode": node.grpc_multi_mode,
        }
    elif node.transport == "xhttp":
        settings: dict[str, Any] = {"path": node.path or "/", "host": node.host}
        if node.xhttp_mode:
            settings["mode"] = node.xhttp_mode
        if node.xhttp_extra:
            settings["extra"] = node.xhttp_extra
        stream["xhttpSettings"] = settings
    elif node.transport == "httpupgrade":
        stream["httpupgradeSettings"] = {"path": node.path or "/", "host": node.host}
    elif node.transport == "raw" and node.header_type != "none":
        stream["rawSettings"] = {"header": {"type": node.header_type}}
    if node.final_mask:
        stream["finalmask"] = node.final_mask
    return stream


def _outbound(node: Node, tag: str) -> dict[str, Any]:
    settings: dict[str, Any]
    if node.protocol == "vless":
        settings = {
            "address": node.address,
            "port": node.port,
            "id": node.credential,
            "encryption": node.encryption,
            "flow": node.flow,
        }
    elif node.protocol == "vmess":
        settings = {
            "address": node.address,
            "port": node.port,
            "id": node.credential,
            "security": node.vmess_security,
        }
    elif node.protocol == "trojan":
        settings = {"address": node.address, "port": node.port, "password": node.credential}
    elif node.protocol == "shadowsocks":
        settings = {
            "address": node.address,
            "port": node.port,
            "password": node.credential,
            "method": node.method,
        }
    else:
        settings = {"address": node.address, "port": node.port}
        if node.credential:
            username, _, password = node.credential.partition(":")
            settings.update({"user": username, "pass": password})
    outbound: dict[str, Any] = {
        "tag": tag,
        "protocol": node.protocol,
        "settings": settings,
    }
    if node.protocol in {"vless", "vmess", "trojan", "shadowsocks", "socks", "http"}:
        outbound["streamSettings"] = _stream_settings(node)
    return outbound


def build_xray_config(config: AppConfig) -> dict[str, Any]:
    errors = config.validate()
    if errors:
        raise ValueError("；".join(errors))

    inbounds: list[dict[str, Any]] = []
    rules: list[dict[str, Any]] = []
    balancers: list[dict[str, Any]] = []
    proxy_domains = [normalize_domain(value) for value in config.proxy_domains if value.strip()]
    direct_domains = [normalize_domain(value) for value in config.direct_domains if value.strip()]
    used_outbound_tags = {"direct"}
    outbound_tags = {node.id: _unique_tag(node.name, used_outbound_tags) for node in config.nodes}
    used_inbound_tags: set[str] = set()
    used_balancer_tags: set[str] = set()
    for inbound in config.inbounds:
        tag = _unique_tag(inbound.name, used_inbound_tags)
        tags = [tag]
        users = (
            [{"user": inbound.auth_username, "pass": inbound.auth_password}]
            if inbound.auth_username
            else []
        )
        settings = (
            {
                "auth": "password" if users else "noauth",
                "users": users,
                "udp": True,
            }
            if inbound.protocol == "socks"
            else {"users": users}
        )
        inbounds.append(
            {
                "tag": tag,
                "listen": inbound.listen,
                "port": inbound.port,
                "protocol": inbound.protocol,
                "settings": settings,
                "sniffing": {
                    "enabled": True,
                    "destOverride": (
                        ["http", "tls", "quic"] if inbound.protocol == "socks" else ["http", "tls"]
                    ),
                    # 允许用 TLS SNI / HTTP Host 覆盖客户端传入的污染 IP。
                    "routeOnly": False,
                },
            }
        )
        if inbound.round_robin:
            balancer_tag = _unique_tag(f"{inbound.name} 轮询", used_balancer_tags)
            selected_ids = inbound.round_robin_node_ids or list(outbound_tags)
            balancers.append(
                {
                    "tag": balancer_tag,
                    "selector": [outbound_tags[node_id] for node_id in selected_ids],
                    "strategy": {"type": "roundRobin"},
                }
            )
            proxy_target = {"balancerTag": balancer_tag}
        else:
            proxy_target = {"outboundTag": outbound_tags[inbound.node_id]}
        if proxy_domains:
            rules.append(
                {
                    "type": "field",
                    "inboundTag": tags,
                    "domain": proxy_domains,
                    **proxy_target,
                }
            )
        if direct_domains:
            rules.append(
                {
                    "type": "field",
                    "inboundTag": tags,
                    "domain": direct_domains,
                    "outboundTag": "direct",
                }
            )
        if inbound.skip_private:
            rules.append(
                {
                    "type": "field",
                    "inboundTag": tags,
                    "ip": ["geoip:private"],
                    "outboundTag": "direct",
                }
            )
        if inbound.route_mode == "bypass_cn":
            rules.append(
                {
                    "type": "field",
                    "inboundTag": tags,
                    "domain": ["geosite:cn"],
                    "outboundTag": "direct",
                }
            )
            rules.append(
                {
                    "type": "field",
                    "inboundTag": tags,
                    "ip": ["geoip:cn"],
                    "outboundTag": "direct",
                }
            )
        rules.append({"type": "field", "inboundTag": tags, **proxy_target})

    log_config = {
        "loglevel": (config.settings.xray_log_level if config.settings.enable_xray_log else "none")
    }
    if config.settings.enable_xray_log and config.settings.xray_log_file.strip():
        log_config["error"] = config.settings.xray_log_file.strip()

    runtime = {
        "log": log_config,
        "inbounds": inbounds,
        "outbounds": [_outbound(node, outbound_tags[node.id]) for node in config.nodes]
        + [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": rules,
            "balancers": balancers,
        },
    }
    dns_servers = [value.strip() for value in config.settings.dns_servers if value.strip()]
    if dns_servers:
        rules.insert(
            0,
            {
                "type": "field",
                "inboundTag": ["dns-module"],
                "outboundTag": "direct",
            },
        )
        runtime["dns"] = {
            "hosts": _dns_hosts(dns_servers, config.settings.enable_ipv6),
            "servers": [
                {
                    "address": "localhost",
                    "domains": ["geosite:private"],
                    "skipFallback": True,
                },
                *dns_servers,
            ],
            "queryStrategy": "UseIP" if config.settings.enable_ipv6 else "UseIPv4",
            "disableCache": False,
            "serveStale": True,
            "serveExpiredTTL": 86400,
            "disableFallback": False,
            "enableParallelQuery": True,
            "useSystemHosts": True,
            "tag": "dns-module",
        }
    return runtime


def normalize_domain(value: str) -> str:
    value = value.strip()
    if any(
        value.startswith(prefix)
        for prefix in ("domain:", "full:", "keyword:", "regexp:", "geosite:")
    ):
        return value
    if value.startswith("*."):
        return f"domain:{value[2:]}"
    return f"domain:{value}"
