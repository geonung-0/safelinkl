"""SafeLink URL analysis engine.

This educational scanner performs bounded, best-effort checks. It is not a
malware verdict engine and must be deployed behind network egress controls.
"""

from __future__ import annotations

import ipaddress
import socket
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup

USER_AGENT = "SafeLink-Scanner/2.0 (+https://github.com/geonung-0/safelinkl)"
MAX_REDIRECTS = 5
MAX_HTML_BYTES = 1_000_000
MAX_FETCH_SECONDS = 15.0
CONNECT_TIMEOUT = 3.0
READ_TIMEOUT = 5.0
ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_PORTS = {80, 443}
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class URLValidationError(ValueError):
    """Raised when a URL is invalid or targets a non-public network address."""


@dataclass(frozen=True)
class Finding:
    code: str
    category: str
    points: int
    message: str


def normalize_url(raw_url: str) -> str:
    """Normalize a user URL and reject ambiguous or unsupported URL forms."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise URLValidationError("검사할 URL을 입력해 주세요.")

    value = raw_url.strip()
    if any(ord(ch) < 32 for ch in value):
        raise URLValidationError("URL에 제어 문자가 포함되어 있습니다.")
    if "://" not in value:
        value = "https://" + value

    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise URLValidationError("URL 형식 또는 포트가 올바르지 않습니다.") from exc

    if scheme not in ALLOWED_SCHEMES:
        raise URLValidationError("HTTP 또는 HTTPS URL만 검사할 수 있습니다.")
    if not hostname:
        raise URLValidationError("URL에 호스트명이 없습니다.")
    if parsed.username is not None or parsed.password is not None:
        raise URLValidationError("계정 정보가 포함된 URL은 허용하지 않습니다.")

    # IDN hostnames are converted to ASCII form before DNS validation.
    try:
        ascii_host = hostname.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise URLValidationError("도메인 이름을 해석할 수 없습니다.") from exc
    if not ascii_host or len(ascii_host) > 253:
        raise URLValidationError("도메인 이름 길이가 올바르지 않습니다.")

    expected_port = 443 if scheme == "https" else 80
    effective_port = port or expected_port
    if effective_port != expected_port:
        raise URLValidationError("HTTPS는 443, HTTP는 80 포트만 허용합니다.")

    netloc = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    # Explicit default ports are omitted for canonical output.
    path = parsed.path or "/"
    return urlunsplit((scheme, netloc, path, parsed.query, ""))


def _assert_public_destination(url: str) -> None:
    """Reject localhost/private/reserved destinations before each HTTP hop.

    This DNS preflight reduces SSRF exposure but does not, by itself, defeat
    DNS rebinding/TOCTOU races. Production deployments must additionally use
    an outbound firewall or isolated fetch service that blocks private ranges.
    """
    parsed = urlsplit(url)
    host = parsed.hostname
    if not host:
        raise URLValidationError("호스트명이 없는 URL입니다.")

    try:
        literal_ip = ipaddress.ip_address(host)
        addresses = [literal_ip]
    except ValueError:
        try:
            answers = socket.getaddrinfo(
                host,
                parsed.port or (443 if parsed.scheme == "https" else 80),
                type=socket.SOCK_STREAM,
            )
        except socket.gaierror as exc:
            raise URLValidationError("도메인의 IP 주소를 확인할 수 없습니다.") from exc
        addresses = []
        for answer in answers:
            address_text = answer[4][0].split("%", 1)[0]
            try:
                addresses.append(ipaddress.ip_address(address_text))
            except ValueError:
                continue

    if not addresses:
        raise URLValidationError("도메인에서 유효한 IP 주소를 찾지 못했습니다.")

    # Fail closed if any DNS answer is non-global, not merely if all are.
    for address in addresses:
        if not address.is_global:
            raise URLValidationError(
                "로컬·사설·예약 IP 주소로 연결하는 요청은 차단했습니다."
            )


def _bounded_fetch(start_url: str) -> tuple[requests.Response | None, str, list[str], str | None]:
    """Fetch a public HTTP(S) URL with manual, validated redirects and a size cap."""
    current_url = start_url
    redirect_chain: list[str] = []
    deadline = time.monotonic() + MAX_FETCH_SECONDS
    session = requests.Session()
    # Do not inherit proxy settings from the host environment.
    session.trust_env = False
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1"})

    try:
        for hop in range(MAX_REDIRECTS + 1):
            if time.monotonic() >= deadline:
                return None, current_url, redirect_chain, "전체 페이지 요청 시간이 허용 한도를 초과했습니다."
            _assert_public_destination(current_url)
            response = session.get(
                current_url,
                allow_redirects=False,
                stream=True,
                timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
                verify=True,
            )

            if response.status_code in REDIRECT_STATUSES:
                location = response.headers.get("Location")
                response.close()
                if not location:
                    return None, current_url, redirect_chain, "리다이렉트 응답에 Location 헤더가 없습니다."
                if hop >= MAX_REDIRECTS:
                    return None, current_url, redirect_chain, "최대 리다이렉트 횟수를 초과했습니다."
                next_url = normalize_url(urljoin(current_url, location))
                redirect_chain.append(next_url)
                current_url = next_url
                continue

            content_type = response.headers.get("Content-Type", "").lower()
            if "text/html" not in content_type and "application/xhtml+xml" not in content_type:
                response.close()
                return response, current_url, redirect_chain, "응답이 HTML 문서가 아니므로 페이지 구조 분석을 생략했습니다."

            declared_length = response.headers.get("Content-Length")
            if declared_length:
                try:
                    if int(declared_length) > MAX_HTML_BYTES:
                        response.close()
                        return None, current_url, redirect_chain, "HTML 응답 크기가 허용 한도를 초과했습니다."
                except ValueError:
                    pass

            chunks: list[bytes] = []
            total = 0
            for chunk in response.iter_content(chunk_size=16_384):
                if time.monotonic() >= deadline:
                    response.close()
                    return None, current_url, redirect_chain, "전체 페이지 요청 시간이 허용 한도를 초과했습니다."
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_HTML_BYTES:
                    response.close()
                    return None, current_url, redirect_chain, "HTML 응답 크기가 허용 한도를 초과했습니다."
                chunks.append(chunk)
            response._content = b"".join(chunks)
            response._content_consumed = True
            return response, current_url, redirect_chain, None

        return None, current_url, redirect_chain, "리다이렉트 처리에 실패했습니다."
    except requests.RequestException as exc:
        return None, current_url, redirect_chain, f"페이지 요청 실패: {type(exc).__name__}"
    finally:
        session.close()


def _analyze_html(html: bytes, page_url: str) -> list[Finding]:
    findings: list[Finding] = []
    soup = BeautifulSoup(html, "html.parser")
    has_password = soup.find("input", attrs={"type": lambda v: isinstance(v, str) and v.lower() == "password"}) is not None
    if has_password and urlsplit(page_url).scheme != "https":
        findings.append(Finding(
            "PASSWORD_OVER_HTTP", "credential_handling", 30,
            "암호 입력 필드가 HTTPS가 아닌 페이지에 있습니다.",
        ))

    page_host = (urlsplit(page_url).hostname or "").lower()
    for form in soup.find_all("form"):
        action = (form.get("action") or "").strip()
        if not action:
            continue
        action_url = urljoin(page_url, action)
        action_parts = urlsplit(action_url)
        action_host = (action_parts.hostname or "").lower()
        if action_parts.scheme not in ALLOWED_SCHEMES:
            findings.append(Finding(
                "FORM_UNSAFE_SCHEME", "form_action", 15,
                "폼 전송 대상이 HTTP(S)가 아닌 스킴을 사용합니다.",
            ))
            continue
        # Only treat a cross-host form as a signal when it handles credentials.
        form_has_password = form.find("input", attrs={"type": lambda v: isinstance(v, str) and v.lower() == "password"}) is not None
        if form_has_password and action_parts.scheme == "http" and urlsplit(page_url).scheme == "https":
            findings.append(Finding(
                "PASSWORD_FORM_DOWNGRADE", "form_action", 20,
                "HTTPS 페이지의 비밀번호 입력 폼이 HTTP로 전송됩니다.",
            ))
            break
        if form_has_password and action_host and action_host != page_host:
            findings.append(Finding(
                "CROSS_HOST_PASSWORD_FORM", "form_action", 25,
                "비밀번호 입력 폼이 현재 페이지와 다른 호스트로 전송됩니다.",
            ))
            break
    return findings


def analyze_url(raw_url: str) -> dict[str, Any]:
    """Analyze URL signals and return a UI-compatible result dictionary."""
    started = time.monotonic()
    normalized_url = normalize_url(raw_url)
    parsed = urlsplit(normalized_url)
    host = parsed.hostname or ""
    findings: list[Finding] = []

    # Lexical signals are intentionally modest. A word like 'login' alone is
    # not evidence of phishing, so it is not scored by itself.
    if len(normalized_url) > 120:
        findings.append(Finding("LONG_URL", "url_structure", 10, "URL 길이가 비교적 깁니다."))
    if len(host.split(".")) >= 5:
        findings.append(Finding("MANY_SUBDOMAINS", "url_structure", 10, "호스트의 서브도메인 단계가 많습니다."))
    try:
        ipaddress.ip_address(host)
        findings.append(Finding("IP_LITERAL_HOST", "url_structure", 20, "도메인 대신 IP 주소를 직접 사용합니다."))
    except ValueError:
        pass
    if "@" in urlsplit(raw_url if "://" in raw_url else "https://" + raw_url).netloc:
        findings.append(Finding("URL_USERINFO", "url_structure", 25, "URL에 사용자 정보 구문(@)이 포함되어 있습니다."))
    if parsed.scheme == "http":
        findings.append(Finding("HTTP_NOT_HTTPS", "transport", 10, "HTTPS가 아닌 HTTP 연결을 사용합니다."))

    response, final_url, redirect_chain, fetch_note = _bounded_fetch(normalized_url)
    status_code = response.status_code if response is not None else None
    if len(redirect_chain) >= 3:
        findings.append(Finding("MANY_REDIRECTS", "redirect", 10, f"리다이렉트가 {len(redirect_chain)}회 발생했습니다."))
    if parsed.scheme == "https" and urlsplit(final_url).scheme == "http":
        findings.append(Finding("HTTPS_TO_HTTP_REDIRECT", "redirect", 25, "HTTPS에서 HTTP로 보안 수준이 낮아지는 리다이렉트가 발생했습니다."))
    if response is not None:
        content_type = response.headers.get("Content-Type", "").lower()
        if "text/html" in content_type or "application/xhtml+xml" in content_type:
            findings.extend(_analyze_html(response.content, final_url))
        response.close()
    elif fetch_note:
        # A failed network fetch is reported as uncertainty, not automatically
        # as evidence that the destination is malicious.
        pass

    score = min(100, sum(f.points for f in findings))
    if score >= 60:
        verdict = "높은 위험도 (High Risk)"
    elif score >= 25:
        verdict = "주의 필요 (Suspicious)"
    else:
        verdict = "낮은 위험도 (Low Risk)"

    if not findings:
        reasons = ["이번 검사에서 뚜렷한 위험 신호를 찾지 못했습니다. 안전성을 보장하는 결과는 아닙니다."]
    else:
        reasons = [f"{f.message} (+{f.points})" for f in findings]
    if fetch_note:
        reasons.append(f"페이지 분석 참고: {fetch_note}")

    return {
        "url": normalized_url,
        "original_url": raw_url.strip(),
        "final_url": final_url,
        "score": score,
        "verdict": verdict,
        "status_code": status_code,
        "redirects": len(redirect_chain),
        "redirect_chain": redirect_chain,
        "reasons": reasons,
        "findings": [asdict(f) for f in findings],
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "duration_ms": round((time.monotonic() - started) * 1000, 2),
        "fetch_note": fetch_note,
    }
