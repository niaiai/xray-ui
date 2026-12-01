from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal
from uuid import uuid4

RouteMode = Literal["global", "bypass_cn"]
InboundProtocol = Literal["http", "socks"]
Protocol = Literal["vless", "vmess", "trojan", "shadowsocks", "socks", "http"]


def new_id() -> str:
    return uuid4().hex


@dataclass(slots=True)
class Node:
    name: str
    protocol: Protocol
    address: str
    port: int
    credential: str = ""
    security: str = "none"
    transport: str = "raw"
    server_name: str = ""
    flow: str = ""
    path: str = ""
    host: str = ""
    public_key: str = ""
    short_id: str = ""
    fingerprint: str = "chrome"
    method: str = "aes-128-gcm"
    encryption: str = "none"
    vmess_security: str = "auto"
    alpn: list[str] = field(default_factory=list)
    ech_config_list: str = ""
    pinned_peer_cert_sha256: str = ""
    verify_peer_cert_by_name: str = ""
    spider_x: str = ""
    mldsa65_verify: str = ""
    grpc_authority: str = ""
    grpc_multi_mode: bool = False
    xhttp_mode: str = ""
    xhttp_extra: dict[str, Any] = field(default_factory=dict)
    final_mask: dict[str, Any] = field(default_factory=dict)
    kcp_mtu: int = 0
    kcp_tti: int = 0
    header_type: str = "none"
    subscription: bool = False
    subscription_url: str = ""
    id: str = field(default_factory=new_id)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> Node:
        migrated = dict(value)
        # Xray 26 已移除 allowInsecure；读取旧配置时丢弃这个无效字段。
        migrated.pop("allow_insecure", None)
        migrated["transport"] = {
            "tcp": "raw",
            "ws": "websocket",
            "h2": "http",
        }.get(str(migrated.get("transport", "raw")).lower(), migrated.get("transport", "raw"))
        return cls(**migrated)


@dataclass(slots=True)
class Inbound:
    name: str
    port: int
    node_id: str
    listen: str = "127.0.0.1"
    route_mode: RouteMode = "global"
    protocol: InboundProtocol = "socks"
    skip_private: bool = True
    round_robin: bool = False
    round_robin_node_ids: list[str] = field(default_factory=list)
    custom_domains: list[str] = field(default_factory=list)
    auth_username: str = ""
    auth_password: str = ""
    id: str = field(default_factory=new_id)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> Inbound:
        return cls(**value)


@dataclass(slots=True)
class AppSettings:
    xray_dir: str = "./"
    ghproxy: str = "https://gh-proxy.com"
    dns_server: str = "https://1.1.1.1/dns-query"
    dns_servers: list[str] = field(
        default_factory=lambda: [
            "https://dns.alidns.com/dns-query",
            "https://1.1.1.1/dns-query",
        ]
    )
    enable_ipv6: bool = False
    enable_xray_log: bool = True
    xray_log_level: str = "warning"
    xray_log_file: str = "./log/xray.log"
    use_ghproxy: bool = True
    auto_update: bool = True
    auto_start_xray: bool = False
    start_with_windows: bool = False
    subscription_url: str = ""
    subscription_urls: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> AppSettings:
        migrated = dict(value)
        if not migrated.get("xray_dir"):
            migrated["xray_dir"] = "./"
        if not migrated.get("ghproxy"):
            migrated["ghproxy"] = "https://gh-proxy.com"
        migrated.setdefault("dns_server", "https://1.1.1.1/dns-query")
        if "dns_servers" not in migrated:
            old_dns = migrated["dns_server"]
            migrated["dns_servers"] = (
                [
                    "https://dns.alidns.com/dns-query",
                    "https://1.1.1.1/dns-query",
                ]
                if old_dns == "https://1.1.1.1/dns-query"
                else [old_dns]
                if old_dns
                else []
            )
        migrated.setdefault("enable_ipv6", False)
        migrated.setdefault("enable_xray_log", True)
        migrated.setdefault("xray_log_level", "warning")
        if migrated.get("xray_log_file", "./xray.log") == "./xray.log":
            migrated["xray_log_file"] = "./log/xray.log"
        if migrated["xray_log_level"] not in {"debug", "info", "warning", "error"}:
            migrated["xray_log_level"] = "warning"
        migrated.setdefault("use_ghproxy", True)
        migrated.setdefault("subscription_url", "")
        migrated.setdefault(
            "subscription_urls",
            [migrated["subscription_url"]] if migrated["subscription_url"] else [],
        )
        return cls(**migrated)


@dataclass(slots=True)
class AppConfig:
    schema_version: int = 2
    settings: AppSettings = field(default_factory=AppSettings)
    nodes: list[Node] = field(default_factory=list)
    inbounds: list[Inbound] = field(default_factory=list)
    proxy_domains: list[str] = field(default_factory=list)
    direct_domains: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> AppConfig:
        inbound_values = [dict(item) for item in value.get("inbounds", [])]
        schema_version = int(value.get("schema_version", 1))
        proxy_domains = list(value.get("proxy_domains", []))
        direct_domains = list(value.get("direct_domains", []))
        # 旧版 direct_domains 的实际语义是强制代理，升级时保持原有行为。
        if schema_version < 2 and not proxy_domains:
            proxy_domains = direct_domains
            direct_domains = []
        for item in inbound_values:
            if item.get("route_mode") == "custom":
                proxy_domains.extend(item.get("custom_domains", []))
                item["route_mode"] = "global"
            elif item.get("route_mode") == "bypass_private":
                item["route_mode"] = "global"
                item["skip_private"] = True
        config = cls(
            schema_version=2,
            settings=AppSettings.from_dict(value.get("settings", {})),
            nodes=[Node.from_dict(item) for item in value.get("nodes", [])],
            inbounds=[Inbound.from_dict(item) for item in inbound_values],
            proxy_domains=list(dict.fromkeys(proxy_domains)),
            direct_domains=list(dict.fromkeys(direct_domains)),
        )
        legacy_url = config.settings.subscription_url
        if legacy_url:
            for node in config.nodes:
                if node.subscription and not node.subscription_url:
                    node.subscription_url = legacy_url
        return config

    def validate(self) -> list[str]:
        errors: list[str] = []
        node_ids = {node.id for node in self.nodes}
        endpoints: set[tuple[str, int]] = set()
        for node in self.nodes:
            if not node.name.strip() or not node.address.strip():
                errors.append("节点名称和地址不能为空")
            if not 1 <= node.port <= 65535:
                errors.append(f"节点 {node.name} 的端口无效")
            if node.protocol not in {"vless", "vmess", "trojan", "shadowsocks", "socks", "http"}:
                errors.append(f"节点 {node.name} 的协议不受支持")
            if node.transport == "http":
                errors.append(f"节点 {node.name} 使用了已移除的 HTTP/H2 传输，请改用 XHTTP")
            elif node.transport not in {
                "raw",
                "websocket",
                "kcp",
                "grpc",
                "httpupgrade",
                "xhttp",
            }:
                errors.append(f"节点 {node.name} 的传输方式 {node.transport} 暂不支持")
            if node.security == "reality" and node.transport not in {
                "raw",
                "grpc",
                "xhttp",
            }:
                errors.append(f"节点 {node.name} 的 REALITY 不支持 {node.transport} 传输")
            if node.protocol in {"vless", "vmess", "trojan", "shadowsocks"} and not node.credential:
                errors.append(f"节点 {node.name} 缺少 UUID 或密码")
            if node.protocol == "vless" and not node.encryption:
                errors.append(f"节点 {node.name} 的 VLESS encryption 不能为空")
        for inbound in self.inbounds:
            endpoint = (inbound.listen, inbound.port)
            if endpoint in endpoints:
                errors.append(f"入站端口重复：{inbound.listen}:{inbound.port}")
            endpoints.add(endpoint)
            if not 1 <= inbound.port <= 65535:
                errors.append(f"入站 {inbound.name} 的端口无效")
            if inbound.node_id not in node_ids:
                errors.append(f"入站 {inbound.name} 未绑定有效节点")
            if inbound.route_mode not in {"global", "bypass_cn"}:
                errors.append(f"入站 {inbound.name} 的路由模式无效")
            if inbound.protocol not in {"http", "socks"}:
                errors.append(f"入站 {inbound.name} 的协议无效")
            if bool(inbound.auth_username) != bool(inbound.auth_password):
                errors.append(f"入站 {inbound.name} 的鉴权用户名和密码必须同时填写")
            if inbound.round_robin:
                selected = inbound.round_robin_node_ids or list(node_ids)
                invalid = set(selected) - node_ids
                if invalid:
                    errors.append(f"入站 {inbound.name} 的轮询节点已失效")
                if len(set(selected)) < 2:
                    errors.append(f"入站 {inbound.name} 启用轮询时至少需要两个节点")
        return errors
