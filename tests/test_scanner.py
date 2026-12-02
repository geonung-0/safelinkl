import socket

import pytest

from scanner import URLValidationError, normalize_url, _assert_public_destination


def test_adds_https_when_scheme_missing():
    assert normalize_url("example.com") == "https://example.com/"


def test_rejects_unsupported_scheme():
    with pytest.raises(URLValidationError):
        normalize_url("file:///etc/passwd")


def test_rejects_userinfo():
    with pytest.raises(URLValidationError):
        normalize_url("https://user:pass@example.com")


def test_rejects_nonstandard_ports():
    with pytest.raises(URLValidationError):
        normalize_url("https://example.com:8443")


def test_rejects_localhost_literal():
    with pytest.raises(URLValidationError):
        _assert_public_destination("http://127.0.0.1/")


def test_rejects_private_dns_answer(monkeypatch):
    answer = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [answer])
    with pytest.raises(URLValidationError):
        _assert_public_destination("https://private.example/")


def test_allows_public_dns_answer(monkeypatch):
    answer = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: [answer])
    _assert_public_destination("https://example.com/")


def test_rejects_scheme_port_mismatch():
    with pytest.raises(URLValidationError):
        normalize_url("https://example.com:80")


def test_rejects_ipv6_loopback():
    with pytest.raises(URLValidationError):
        _assert_public_destination("http://[::1]/")


def test_normalize_removes_fragment_and_trailing_dot():
    assert normalize_url("https://Example.com./path#fragment") == "https://example.com/path"


def test_login_path_alone_is_not_scored(monkeypatch):
    import scanner

    monkeypatch.setattr(
        scanner,
        "_bounded_fetch",
        lambda url: (None, url, [], "테스트를 위해 네트워크 요청을 생략했습니다."),
    )
    result = scanner.analyze_url("https://example.com/login")
    assert result["score"] == 0
    assert result["verdict"] == "낮은 위험도 (Low Risk)"


def test_password_field_over_plain_http_is_flagged():
    from scanner import _analyze_html

    html = b'<html><form><input type="password"></form></html>'
    findings = _analyze_html(html, "http://example.com/login")
    assert any(item.code == "PASSWORD_OVER_HTTP" for item in findings)
