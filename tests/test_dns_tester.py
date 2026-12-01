from xray_ui.dns_tester import test_dns_server as measure_dns


def test_doh_latency_test_sends_dns_message(monkeypatch):
    requested = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, _size):
            return b"response"

    def open_request(request, timeout):
        requested.append((request, timeout))
        return Response()

    monkeypatch.setattr("xray_ui.dns_tester.urlopen", open_request)

    elapsed = measure_dns("https://dns.example/dns-query")

    assert elapsed >= 0
    assert "?dns=" in requested[0][0].full_url
    assert requested[0][0].headers["Accept"] == "application/dns-message"


def test_ipv6_dns_address_is_not_truncated(monkeypatch):
    requested = []

    monkeypatch.setattr(
        "xray_ui.dns_tester.socket.getaddrinfo",
        lambda host, port, type: (
            requested.append((host, port, type)) or [(None, None, None, None, (host, port, 0, 0))]
        ),
    )

    class Socket:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def settimeout(self, _timeout):
            pass

        def sendto(self, _query, _address):
            pass

        def recvfrom(self, _size):
            return b"response", None

    monkeypatch.setattr("xray_ui.dns_tester.socket.socket", lambda *_args: Socket())

    measure_dns("2001:4860:4860::8888")

    assert requested[0][0] == "2001:4860:4860::8888"
