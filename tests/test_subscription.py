import base64

import pytest

from xray_ui.subscription import fetch_subscription, parse_subscription

LINKS = (
    "vless://uuid@example.com:443?security=tls&type=tcp#A\n"
    "trojan://password@example.net:443?security=tls&type=tcp#B"
)


def test_parse_plain_subscription_marks_nodes_as_subscription():
    nodes = parse_subscription(LINKS)

    assert [node.name for node in nodes] == ["A", "B"]
    assert all(node.subscription for node in nodes)


def test_parse_base64_subscription():
    content = base64.urlsafe_b64encode(LINKS.encode()).decode().rstrip("=")

    assert len(parse_subscription(content)) == 2


def test_subscription_requires_at_least_one_supported_node():
    with pytest.raises(ValueError, match="没有可用节点"):
        parse_subscription("ftp://example.com/file")


def test_fetch_subscription_records_source_url(monkeypatch):
    class Response:
        headers = type(
            "Headers",
            (),
            {
                "get_content_charset": lambda self: "utf-8",
                "get": lambda self, _key: None,
            },
        )()

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, _size):
            return LINKS.encode()

    monkeypatch.setattr("xray_ui.subscription.urlopen", lambda *_args, **_kwargs: Response())

    nodes = fetch_subscription("https://example.com/sub")

    assert all(node.subscription_url == "https://example.com/sub" for node in nodes)
