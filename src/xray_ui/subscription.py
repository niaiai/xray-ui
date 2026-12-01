from __future__ import annotations

import base64
from urllib.request import Request, urlopen

from . import __version__
from .models import Node
from .share_links import parse_share_link

MAX_SUBSCRIPTION_BYTES = 10 * 1024 * 1024


def parse_subscription(content: str) -> list[Node]:
    """解析常见的明文或 Base64 分享链接订阅。"""
    text = content.strip().lstrip("\ufeff")
    if "://" not in text:
        try:
            raw = text.encode("ascii")
            text = base64.urlsafe_b64decode(raw + b"=" * (-len(raw) % 4)).decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError, ValueError) as error:
            raise ValueError("订阅内容不是有效的分享链接列表或 Base64 内容") from error

    nodes: list[Node] = []
    errors: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        value = line.strip()
        if not value or value.startswith(("#", "//")):
            continue
        try:
            node = parse_share_link(value)
            node.subscription = True
            nodes.append(node)
        except ValueError as error:
            errors.append(f"第 {number} 行：{error}")
    if not nodes:
        detail = f"（{'；'.join(errors[:3])}）" if errors else ""
        raise ValueError(f"订阅中没有可用节点{detail}")
    return nodes


def fetch_subscription(url: str, timeout: int = 20) -> list[Node]:
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError("订阅地址必须以 http:// 或 https:// 开头")
    request = Request(url, headers={"User-Agent": f"xray-ui/{__version__}"})
    with urlopen(request, timeout=timeout) as response:
        content_length = response.headers.get("Content-Length")
        if content_length and int(content_length) > MAX_SUBSCRIPTION_BYTES:
            raise ValueError("订阅内容超过 10 MB 限制")
        charset = response.headers.get_content_charset() or "utf-8"
        raw = response.read(MAX_SUBSCRIPTION_BYTES + 1)
        if len(raw) > MAX_SUBSCRIPTION_BYTES:
            raise ValueError("订阅内容超过 10 MB 限制")
        content = raw.decode(charset, errors="replace")
    nodes = parse_subscription(content)
    for node in nodes:
        node.subscription_url = url
    return nodes
